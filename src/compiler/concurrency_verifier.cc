#include "rut/compiler/concurrency_verifier.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"

namespace rut::verify {
namespace {

// Stored graph references carry the full unsigned 32-bit domain including kNoIndex.
template <typename T>
concept PackedOrdinal = detail::RangeSource<T> && detail::kRangeSourceBegin<T> >= 0 &&
                        detail::kRangeSourceEnd<T> <= __int128_t{UINT32_MAX} + 1;

struct Node {
    State state{};
    u32 parent = kNoIndex;
    u32 parent_action = kNoIndex;
    u32 head = kNoIndex;
    u32 index = kNoIndex;
    u32 low = 0;
    u32 component = kNoIndex;
    u64 enabled = 0;
    bool active = false;
    bool terminal = false;
};

struct Edge {
    u32 target = 0;
    u32 action = 0;
    u32 next = kNoIndex;
};

struct Frame {
    u32 node = 0;
    u32 next = kNoIndex;
};

struct Explorer {
    static constexpr i64 kMaxStates = 0x100000;
    static constexpr i64 kMaxEdges = 0x1000000;
    static constexpr i64 kMaxActions = 0x100000;
    static constexpr i64 kMaxInvariants = 1024;
    static constexpr i64 kMaxActorCount = kMaxActors;
    static constexpr i64 kMaxLocationsPerActor = UINT16_MAX;
    static constexpr i64 kMaxLocations = kMaxActorCount * kMaxLocationsPerActor;
    static constexpr i64 kMaxTableSize = kMaxStates * 2;
    // Each state visits each invariant and at most each action once.
    static constexpr i64 kMaxWork = kMaxStates * (kMaxActions + kMaxInvariants);
    using StateCount = range_int<0, kMaxStates + 1>;
    using StateIndex = range_int<0, kMaxStates>;
    using EdgeCount = range_int<0, kMaxEdges + 1>;
    using EdgeIndex = range_int<0, kMaxEdges>;
    using ActionCount = range_int<0, kMaxActions + 1>;
    using ActionIndex = range_int<0, kMaxActions>;
    using LocationCount = range_int<0, kMaxLocations + 1>;
    using ActorSlots = checked_index_range<kMaxActors>;
    using ActorIndex = ActorSlots::index_type;
    using StateSlots = checked_index_range<kMaxStates>;
    using ActionSlots = checked_index_range<kMaxActions>;
    using InvariantSlots = checked_index_range<kMaxInvariants>;
    using StateId = decltype(Node::parent);
    using GraphId = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using ActionId = decltype(Model::action_count);
    using StoredActionId = range_int<0, __int128_t{UINT32_MAX} + 1>;

    template <typename Index>
    struct Cursor {
        Index index{};
        bool has_value = false;
    };

    using StateCursor = Cursor<StateIndex>;
    using EdgeCursor = Cursor<EdgeIndex>;
    using ActionCursor = Cursor<ActionIndex>;

    // Loop types include the terminal endpoint. Call only under a loop bound
    // that leaves room for this step; a violation is an internal invariant bug.
    template <i64 Begin, __int128_t End>
    static void advance(range_int<Begin, End>* value) {
        if (!value->try_set((*value + range_constant<1>()).value()))
            RUT_TRAP("verifier loop exceeded its terminal range");
    }

    const Model& model;
    Limits limits;
    MmapArena arena{};
    Node* nodes = nullptr;
    Edge* edges = nullptr;
    u32* table = nullptr;
    u32 table_size = 0;
    u32* action_heads = nullptr;
    u32* action_next = nullptr;
    u32 bases[kMaxActors]{};
    u32* stack = nullptr;
    u32* scratch = nullptr;
    u32* path_parent = nullptr;
    u32* path_action = nullptr;
    Frame* frames = nullptr;
    Result result{};
    ActorSlots actor_slots{};
    StateCount state_limit{};
    EdgeCount edge_limit{};
    ActionSlots action_slots{};
    InvariantSlots invariant_slots{};

    template <PackedOrdinal Stored>
    [[nodiscard]] bool load_state(Stored raw, StateCursor* out) const {
        if (raw == kNoIndex) {
            out->has_value = false;
            return true;
        }
        StateIndex checked;
        if (!checked.try_set(raw) || checked >= result.state_count) return false;
        out->index = checked;
        out->has_value = true;
        return true;
    }

    template <PackedOrdinal Stored>
    [[nodiscard]] bool load_edge(Stored raw, EdgeCursor* out) const {
        if (raw == kNoIndex) {
            out->has_value = false;
            return true;
        }
        EdgeIndex checked;
        if (!checked.try_set(raw) || checked >= result.edge_count) return false;
        out->index = checked;
        out->has_value = true;
        return true;
    }

    template <PackedOrdinal Stored>
    [[nodiscard]] bool load_action(Stored raw, ActionCursor* out) const {
        if (raw == kNoIndex) {
            out->has_value = false;
            return true;
        }
        ActionIndex checked;
        if (!checked.try_set(raw) || checked >= action_slots.size().value()) return false;
        out->index = checked;
        out->has_value = true;
        return true;
    }

    template <typename T>
    [[nodiscard]] bool push(T* storage, StateCount* count, const T& value) {
        static_assert(__is_trivially_assignable(T&, const T&));
        StateIndex slot;
        if (!slot.try_set(count->value()) || slot >= state_limit.value()) return false;
        storage[slot.index()] = value;
        *count = slot + range_constant<1>();
        return true;
    }

    template <typename T>
    [[nodiscard]] static bool pop(T* storage, StateCount* count, T* out) {
        range_int<1, kMaxStates + 1> nonempty;
        if (!nonempty.try_set(count->value())) return false;
        const auto slot = nonempty - range_constant<1>();
        *count = slot;
        *out = storage[slot.index()];
        return true;
    }

    [[nodiscard]] bool take_work() {
        range_int<0, kMaxWork + 1> count;
        range_int<1, kMaxWork + 1> next;
        if (!count.try_set(result.work_count) ||
            !next.try_set((count + range_constant<1>()).value()))
            return false;
        // Preserve postincrement observation: a failed budget check counts too.
        result.work_count = next.to_u64();
        return count != limits.action_checks;
    }

    ~Explorer() { arena.destroy(); }

    bool fail(Issue issue, u32 state = 0, u32 action = kNoIndex) {
        result.issue = issue;
        result.action = action;
        StateIndex index;
        if (nodes && scratch && index.try_set(state) && index < result.state_count) {
            result.witness = nodes[index.index()].state;
            if (!prefix(GraphId{index})) result.trace_truncated = true;
        }
        return false;
    }

    void append(StoredActionId action, StateIndex state) {
        range_int<0, Result::kMaxTrace> slot;
        if (!slot.try_set(result.trace_count)) {
            result.trace_truncated = true;
            return;
        }
        slot.at(result.trace) = {action.to<ActionId>(), nodes[state.index()].state};
        result.trace_count = (slot + range_constant<1>()).to<decltype(result.trace_count)>();
    }

    [[nodiscard]] bool prefix(GraphId state) {
        StateCount count;
        StateCursor cursor;
        if (!load_state(state.to<StateId>(), &cursor)) return false;
        while (cursor.has_value) {
            const StateIndex at = cursor.index;
            if (!push(scratch, &count, at.to<StateId>())) return false;
            if (!load_state(nodes[at.index()].parent, &cursor)) return false;
        }
        while (count != 0) {
            StateId at = 0;
            if (!pop(scratch, &count, &at)) return false;
            StateCursor checked;
            if (!load_state(at, &checked) || !checked.has_value) return false;
            append(StoredActionId{nodes[checked.index.index()].parent_action}, checked.index);
        }
        return true;
    }

    bool init() {
        if (!model.actor_count || !ActorSlots::try_make(model.actor_count, &actor_slots) ||
            (model.action_count && !model.actions) ||
            (model.invariant_count && !model.invariants) || !limits.states ||
            !ActionSlots::try_make(model.action_count, &action_slots) ||
            !InvariantSlots::try_make(model.invariant_count, &invariant_slots) ||
            !state_limit.try_set(limits.states) || !limits.edges ||
            !edge_limit.try_set(limits.edges))
            return fail(Issue::InvalidModel);
        LocationCount locations;
        for (const auto a : actor_slots) {
            const auto& actor = model.actors[a.index()];
            if (!actor.location_count || actor.initial >= actor.location_count ||
                actor.terminal >= actor.location_count)
                return fail(Issue::InvalidModel);
            bases[a.index()] = locations.to<decltype(Node::parent)>();
            if (!locations.try_set((locations + range_int{actor.location_count}).value()))
                return fail(Issue::InvalidModel);
        }
        for (const ActionIndex i : action_slots) {
            const auto& action = model.actions[i.index()];
            ActorIndex actor_index;
            if (!actor_index.try_set(action.actor) || actor_index >= actor_slots.size().value())
                return fail(Issue::InvalidModel);
            const auto& actor = actor_index.at(model.actors);
            if (action.from >= actor.location_count || action.to >= actor.location_count ||
                action.from == actor.terminal ||
                (action.fairness != kNoFairness && action.fairness >= 64) ||
                (action.guard_set & action.guard_clear) || (action.set & action.clear) ||
                (action.assert_set & action.assert_clear))
                return fail(Issue::InvalidModel);
        }
        for (const auto i : invariant_slots) {
            const auto& invariant = model.invariants[i.index()];
            if ((invariant.when_set & invariant.when_clear) ||
                (invariant.require_set & invariant.require_clear))
                return fail(Issue::InvalidModel);
        }
        if (!arena.init(4096)) return fail(Issue::OutOfMemory);
        range_int<1, kMaxTableSize + 1> table_capacity;
        const auto requested_table = state_limit.scaled_by<2>();
        while (table_capacity < requested_table.value()) {
            if (!table_capacity.try_set(table_capacity.scaled_by<2>().value()))
                return fail(Issue::InvalidModel);
        }
        table_size = table_capacity.to<decltype(table_size)>();
        nodes = arena.alloc_array<Node>(state_limit);
        edges = arena.alloc_array<Edge>(edge_limit);
        table = arena.alloc_array<StateId>(table_capacity);
        action_heads = arena.alloc_array<ActionId>(locations);
        action_next = arena.alloc_array<ActionId>(action_slots.size());
        stack = arena.alloc_array<StateId>(state_limit);
        scratch = arena.alloc_array<StateId>(state_limit);
        path_parent = arena.alloc_array<StateId>(state_limit);
        path_action = arena.alloc_array<ActionId>(state_limit);
        frames = arena.alloc_array<Frame>(state_limit);
        if (!nodes || !edges || !table || !action_heads || (model.action_count && !action_next) ||
            !stack || !scratch || !path_parent || !path_action || !frames)
            return fail(Issue::OutOfMemory);
        checked_index_range<kMaxLocations> location_slots;
        if (!decltype(location_slots)::try_make(locations.value(), &location_slots))
            return fail(Issue::InvalidModel);
        for (const auto i : location_slots) action_heads[i.index()] = kNoIndex;
        // Preserve input order in each location's successor list.
        ActionCount remaining = action_slots.size();
        while (remaining != 0) {
            range_int<1, kMaxActions + 1> nonempty;
            if (!nonempty.try_set(remaining.value())) return fail(Issue::InvalidModel);
            const auto i = nonempty - range_constant<1>();
            remaining = i;
            const auto& action = model.actions[i.index()];
            ActorIndex actor_index;
            if (!actor_index.try_set(action.actor)) return fail(Issue::InvalidModel);
            range_int<0, kMaxLocations> location;
            if (!location.try_set(
                    (range_int{actor_index.at(bases)} + range_int{action.from}).value()))
                return fail(Issue::InvalidModel);
            action_next[i.index()] = action_heads[location.index()];
            action_heads[location.index()] = i.to<ActionId>();
        }
        return true;
    }

    u64 hash(const State& state) const {
        u64 value = state.bits ^ 0x9e3779b97f4a7c15ull;
        for (const auto actor : actor_slots)
            value = (ModularBits{value ^ state.locations[actor.index()]} *
                     ModularBits{u64{0x100000001b3ull}})
                        .bits();
        value ^= shift_right_bits<33u>(value);
        value = (ModularBits{value} * ModularBits{u64{0xff51afd7ed558ccdull}}).bits();
        return value ^ shift_right_bits<33u>(value);
    }

    bool equal(const State& a, const State& b) const {
        if (a.bits != b.bits) return false;
        for (const auto actor : actor_slots)
            if (a.locations[actor.index()] != b.locations[actor.index()]) return false;
        return true;
    }

    u32 intern(const State& state, u32 parent, u32 action) {
        range_int<1, kMaxTableSize + 1> capacity;
        if (!capacity.try_set(table_size)) return kNoIndex;
        const auto mask = (capacity - range_constant<1>()).to<decltype(table_size)>();
        range_int<0, kMaxTableSize> bucket;
        const auto low_hash = bounded_remainder<kMaxTableSize>(hash(state));
        if (!bucket.try_set(low_hash.to<decltype(table_size)>() & mask)) return kNoIndex;
        while (table[bucket.index()]) {
            range_int<1, kMaxStates + 1> encoded;
            if (!encoded.try_set(table[bucket.index()])) return kNoIndex;
            const auto id = encoded - range_constant<1>();
            if (equal(nodes[id.index()].state, state)) return id.to<StateId>();
            const auto next = (bucket + range_constant<1>()).to<decltype(table_size)>();
            if (!bucket.try_set(next & mask)) return kNoIndex;
        }
        StateIndex slot;
        if (!slot.try_set(result.state_count) || slot >= state_limit.value()) return kNoIndex;
        const auto next = slot + range_constant<1>();
        result.state_count = next.to<decltype(result.state_count)>();
        nodes[slot.index()].state = state;
        nodes[slot.index()].parent = parent;
        nodes[slot.index()].parent_action = action;
        table[bucket.index()] = next.to<StateId>();
        return slot.to<StateId>();
    }

    bool explore() {
        State initial{};
        initial.bits = model.initial_bits;
        for (const auto a : actor_slots)
            initial.locations[a.index()] = model.actors[a.index()].initial;
        if (intern(initial, kNoIndex, kNoIndex) == kNoIndex) return fail(Issue::StateLimit);
        for (StateCount position; position < result.state_count;) {
            StateIndex state;
            if (!state.try_set(position.value())) return fail(Issue::InvalidModel);
            position = state + range_constant<1>();
            const auto id = state.to<StateId>();
            Node& node = nodes[state.index()];
            for (const auto i : invariant_slots) {
                if (!take_work()) return fail(Issue::WorkLimit, id);
                const auto& invariant = model.invariants[i.index()];
                const u64 kBits = node.state.bits;
                if ((kBits & invariant.when_set) == invariant.when_set &&
                    !(kBits & invariant.when_clear) &&
                    ((kBits & invariant.require_set) != invariant.require_set ||
                     (kBits & invariant.require_clear))) {
                    result.invariant = i.to<decltype(result.invariant)>();
                    return fail(Issue::InvariantViolation, id);
                }
            }
            bool terminal = true;
            for (const auto a : actor_slots)
                terminal &= node.state.locations[a.index()] == model.actors[a.index()].terminal;
            if (terminal) {
                if (node.state.bits & model.terminal_clear) return fail(Issue::ResourceLeak, id);
                node.terminal = true;
                continue;
            }
            for (const auto a : actor_slots) {
                range_int<0, kMaxLocations> location;
                if (!location.try_set(
                        (range_int{bases[a.index()]} + range_int{node.state.locations[a.index()]})
                            .value()))
                    return fail(Issue::InvalidModel, id);
                ActionCursor action_cursor;
                if (!load_action(action_heads[location.index()], &action_cursor))
                    return fail(Issue::InvalidModel, id);
                while (action_cursor.has_value) {
                    const ActionIndex action_index = action_cursor.index;
                    ActionCursor next_action;
                    if (!load_action(action_next[action_index.index()], &next_action))
                        return fail(Issue::InvalidModel, id);
                    action_cursor = next_action;
                    const Action& action = model.actions[action_index.index()];
                    const auto action_id = action_index.to<ActionId>();
                    if (!take_work()) return fail(Issue::WorkLimit, id, action_id);
                    if ((node.state.bits & action.guard_set) != action.guard_set ||
                        (node.state.bits & action.guard_clear))
                        continue;
                    if ((node.state.bits & action.assert_set) != action.assert_set ||
                        (node.state.bits & action.assert_clear))
                        return fail(Issue::UnsafeAction, id, action_id);
                    range_int<0, kMaxEdges> edge_slot;
                    if (!edge_slot.try_set(result.edge_count) || edge_slot >= edge_limit.value())
                        return fail(Issue::EdgeLimit, id, action_id);
                    State next = node.state;
                    next.locations[a.index()] = action.to;
                    next.bits = (next.bits & ~action.clear) | action.set;
                    const auto kTarget = intern(next, id, action_id);
                    if (kTarget == kNoIndex) return fail(Issue::StateLimit, id, action_id);
                    Edge& edge = edges[edge_slot.index()];
                    result.edge_count =
                        (edge_slot + range_constant<1>()).to<decltype(result.edge_count)>();
                    edge = {kTarget, action_id, node.head};
                    node.head = edge_slot.to<decltype(node.head)>();
                    if (action.fairness != kNoFairness) {
                        range_int<0, 64> group;
                        if (!group.try_set(action.fairness))
                            return fail(Issue::InvalidModel, id, action_id);
                        node.enabled |= bit_mask_at<u64>(group);
                    }
                }
            }
            if (node.head == kNoIndex) return fail(Issue::Deadlock, id);
        }
        return true;
    }

    // Connect two vertices within an SCC, recording an actual executable path.
    [[nodiscard]] bool connect(GraphId from_id, GraphId to_id, GraphId component_id) {
        StateCursor from_cursor;
        StateCursor to_cursor;
        if (!load_state(from_id.to<StateId>(), &from_cursor) ||
            !load_state(to_id.to<StateId>(), &to_cursor) || !from_cursor.has_value ||
            !to_cursor.has_value)
            return false;
        const StateIndex from = from_cursor.index;
        const StateIndex to = to_cursor.index;
        const auto component = component_id.to<decltype(Node::component)>();
        if (from.value() == to.value()) return true;
        StateSlots state_slots;
        if (!StateSlots::try_make(result.state_count, &state_slots)) return false;
        for (const StateIndex i : state_slots) path_parent[i.index()] = kNoIndex;
        StateCount begin;
        StateCount end;
        if (!push(scratch, &end, from.to<StateId>())) return false;
        path_parent[from.index()] = from.to<StateId>();
        while (begin < end.value() && path_parent[to.index()] == kNoIndex) {
            StateIndex slot;
            if (!slot.try_set(begin.value())) return false;
            StateCursor at;
            if (!load_state(scratch[slot.index()], &at) || !at.has_value) return false;
            begin = slot + range_constant<1>();
            EdgeCursor edge_cursor;
            if (!load_edge(nodes[at.index.index()].head, &edge_cursor)) return false;
            while (edge_cursor.has_value) {
                const EdgeIndex edge_index = edge_cursor.index;
                const Edge& edge = edges[edge_index.index()];
                EdgeCursor next_edge;
                StateCursor target;
                if (!load_edge(edge.next, &next_edge) || !load_state(edge.target, &target) ||
                    !target.has_value)
                    return false;
                edge_cursor = next_edge;
                if (nodes[target.index.index()].component != component ||
                    path_parent[target.index.index()] != kNoIndex)
                    continue;
                ActionCursor action;
                if (!load_action(edge.action, &action) || !action.has_value) return false;
                path_parent[target.index.index()] = at.index.to<StateId>();
                path_action[target.index.index()] = edge.action;
                if (!push(scratch, &end, target.index.to<StateId>())) return false;
            }
        }
        if (path_parent[to.index()] == kNoIndex) return false;
        StateCount count;
        StateCursor at;
        if (!load_state(to.to<StateId>(), &at) || !at.has_value) return false;
        while (at.index.value() != from.value()) {
            if (!push(scratch, &count, at.index.to<StateId>())) return false;
            if (!load_state(path_parent[at.index.index()], &at) || !at.has_value) return false;
        }
        while (count != 0) {
            StateId at = 0;
            if (!pop(scratch, &count, &at)) return false;
            StateCursor checked;
            if (!load_state(at, &checked) || !checked.has_value) return false;
            ActionCursor action;
            if (!load_action(path_action[checked.index.index()], &action) || !action.has_value)
                return false;
            append(action.index, checked.index);
        }
        return true;
    }

    [[nodiscard]] bool cycle_trace(GraphId root_id, GraphId component_id) {
        StateCursor root_cursor;
        if (!load_state(root_id.to<StateId>(), &root_cursor) || !root_cursor.has_value)
            return false;
        const StateIndex root = root_cursor.index;
        const auto component = component_id.to<decltype(Node::component)>();
        if (!prefix(root_id)) return false;
        range_int<1, Result::kMaxTrace + 1> nonempty;
        result.cycle_start =
            !result.trace_truncated && nonempty.try_set(result.trace_count)
                ? (nonempty - range_constant<1>()).to<decltype(result.cycle_start)>()
                : kNoIndex;
        StateIndex at = root;
        StateSlots state_slots;
        if (!StateSlots::try_make(result.state_count, &state_slots)) return false;
        // Include a witness for every fairness group: an internal action or a
        // state where that group is disabled. Touring them yields a fair lasso.
        for (range_int<0, 65> position; position < 64; advance(&position)) {
            range_int<0, 64> group;
            if (!group.try_set(position.value())) return false;
            if (!(model.weak_fairness & bit_mask_at<u64>(group))) continue;
            StateId chosen_node = kNoIndex;
            decltype(Edge::next) chosen_edge = kNoIndex;
            for (const StateIndex id : state_slots) {
                if (nodes[id.index()].component != component) continue;
                if (!(nodes[id.index()].enabled & bit_mask_at<u64>(group)))
                    chosen_node = id.to<StateId>();
                EdgeCursor edge_cursor;
                if (!load_edge(nodes[id.index()].head, &edge_cursor)) return false;
                while (edge_cursor.has_value) {
                    const EdgeIndex edge_index = edge_cursor.index;
                    const Edge& edge = edges[edge_index.index()];
                    EdgeCursor next_edge;
                    StateCursor target;
                    ActionCursor action;
                    if (!load_edge(edge.next, &next_edge) || !load_state(edge.target, &target) ||
                        !target.has_value || !load_action(edge.action, &action) ||
                        !action.has_value)
                        return false;
                    edge_cursor = next_edge;
                    if (nodes[target.index.index()].component == component &&
                        group == model.actions[action.index.index()].fairness) {
                        chosen_node = id.to<StateId>();
                        chosen_edge = edge_index.to<decltype(Edge::next)>();
                        break;
                    }
                }
                if (chosen_edge != kNoIndex) break;
            }
            if (!connect(GraphId{at}, GraphId{chosen_node}, component_id)) return false;
            StateCursor chosen;
            if (!load_state(chosen_node, &chosen) || !chosen.has_value) return false;
            at = chosen.index;
            if (chosen_edge != kNoIndex) {
                EdgeCursor edge;
                if (!load_edge(chosen_edge, &edge) || !edge.has_value) return false;
                const Edge& selected = edges[edge.index.index()];
                StateCursor target;
                ActionCursor action;
                if (!load_state(selected.target, &target) || !target.has_value ||
                    !load_action(selected.action, &action) || !action.has_value)
                    return false;
                at = target.index;
                append(action.index, target.index);
            }
        }
        // Even a cycle with no fairness obligations needs one non-empty step.
        EdgeCursor edge_cursor;
        if (!load_edge(nodes[at.index()].head, &edge_cursor)) return false;
        while (edge_cursor.has_value) {
            const EdgeIndex edge_index = edge_cursor.index;
            const Edge& edge = edges[edge_index.index()];
            EdgeCursor next_edge;
            StateCursor target;
            ActionCursor action;
            if (!load_edge(edge.next, &next_edge) || !load_state(edge.target, &target) ||
                !target.has_value || !load_action(edge.action, &action) || !action.has_value)
                return false;
            edge_cursor = next_edge;
            if (nodes[target.index.index()].component != component) continue;
            append(action.index, target.index);
            at = target.index;
            break;
        }
        return connect(GraphId{at}, root_id, component_id);
    }

    bool liveness() {
        StateCount sequence;
        StateCount stack_count;
        StateCount component;
        StateSlots state_slots;
        if (!StateSlots::try_make(result.state_count, &state_slots))
            return fail(Issue::InvalidModel);
        for (const StateIndex root : state_slots) {
            if (nodes[root.index()].terminal || nodes[root.index()].index != kNoIndex) continue;
            StateCount depth;
            nodes[root.index()].index = nodes[root.index()].low =
                sequence.to<decltype(Node::index)>();
            advance(&sequence);
            nodes[root.index()].active = true;
            if (!push(stack, &stack_count, root.to<StateId>()) ||
                !push(frames, &depth, Frame{root.to<StateId>(), nodes[root.index()].head}))
                return fail(Issue::StateLimit, root.to<StateId>());
            while (depth != 0) {
                range_int<1, kMaxStates + 1> nonempty;
                if (!nonempty.try_set(depth.value()))
                    return fail(Issue::StateLimit, root.to<StateId>());
                const auto frame_index = nonempty - range_constant<1>();
                Frame& frame = frames[frame_index.index()];
                StateCursor frame_node;
                if (!load_state(frame.node, &frame_node) || !frame_node.has_value)
                    return fail(Issue::InvalidModel, root.to<StateId>());
                Node& node = nodes[frame_node.index.index()];
                EdgeCursor edge_cursor;
                if (!load_edge(frame.next, &edge_cursor))
                    return fail(Issue::InvalidModel, root.to<StateId>());
                if (edge_cursor.has_value) {
                    const Edge& edge = edges[edge_cursor.index.index()];
                    EdgeCursor next_edge;
                    StateCursor target;
                    ActionCursor action;
                    if (!load_edge(edge.next, &next_edge) || !load_state(edge.target, &target) ||
                        !target.has_value || !load_action(edge.action, &action) ||
                        !action.has_value)
                        return fail(Issue::InvalidModel, root.to<StateId>());
                    frame.next =
                        next_edge.has_value ? next_edge.index.to<decltype(frame.next)>() : kNoIndex;
                    if (nodes[target.index.index()].terminal) continue;
                    if (nodes[target.index.index()].index == kNoIndex) {
                        nodes[target.index.index()].index = nodes[target.index.index()].low =
                            sequence.to<decltype(Node::index)>();
                        advance(&sequence);
                        nodes[target.index.index()].active = true;
                        if (!push(stack, &stack_count, target.index.to<StateId>()) ||
                            !push(frames,
                                  &depth,
                                  Frame{target.index.to<StateId>(),
                                        nodes[target.index.index()].head}))
                            return fail(Issue::StateLimit, target.index.to<StateId>());
                    } else if (nodes[target.index.index()].active &&
                               nodes[target.index.index()].index < node.low) {
                        node.low = nodes[target.index.index()].index;
                    }
                    continue;
                }
                const StateIndex id = frame_node.index;
                depth = frame_index;
                if (nonempty.try_set(depth.value())) {
                    const auto parent = nonempty - range_constant<1>();
                    StateCursor parent_state;
                    if (!load_state(frames[parent.index()].node, &parent_state) ||
                        !parent_state.has_value)
                        return fail(Issue::InvalidModel, root.to<StateId>());
                    auto& parent_node = nodes[parent_state.index.index()];
                    if (node.low < parent_node.low) parent_node.low = node.low;
                }
                if (node.low != node.index) continue;
                const StateCount old_count = stack_count;
                u64 always_enabled = model.weak_fairness;
                StateIndex member;
                do {
                    StateId raw_member = kNoIndex;
                    if (!pop(stack, &stack_count, &raw_member))
                        return fail(Issue::StateLimit, id.to<StateId>());
                    StateCursor member_state;
                    if (!load_state(raw_member, &member_state) || !member_state.has_value)
                        return fail(Issue::InvalidModel, id.to<StateId>());
                    member = member_state.index;
                    nodes[member.index()].active = false;
                    nodes[member.index()].component = component.to<decltype(Node::component)>();
                    always_enabled &= nodes[member.index()].enabled;
                } while (member.value() != id.value());
                u64 internal_groups = 0;
                bool cyclic = (old_count - stack_count).value() > 1;
                for (StateCount position = stack_count; position < old_count.value();) {
                    StateIndex slot;
                    if (!slot.try_set(position.value()))
                        return fail(Issue::InvalidModel, id.to<StateId>());
                    position = slot + range_constant<1>();
                    StateCursor current;
                    if (!load_state(stack[slot.index()], &current) || !current.has_value)
                        return fail(Issue::InvalidModel, id.to<StateId>());
                    EdgeCursor edge_cursor;
                    if (!load_edge(nodes[current.index.index()].head, &edge_cursor))
                        return fail(Issue::InvalidModel, id.to<StateId>());
                    while (edge_cursor.has_value) {
                        const Edge& edge = edges[edge_cursor.index.index()];
                        EdgeCursor next_edge;
                        StateCursor target;
                        ActionCursor action;
                        if (!load_edge(edge.next, &next_edge) ||
                            !load_state(edge.target, &target) || !target.has_value ||
                            !load_action(edge.action, &action) || !action.has_value)
                            return fail(Issue::InvalidModel, id.to<StateId>());
                        edge_cursor = next_edge;
                        if (component != nodes[target.index.index()].component) continue;
                        cyclic |= target.index.to<StateId>() == current.index.to<StateId>();
                        const auto group = model.actions[action.index.index()].fairness;
                        if (group != kNoFairness) {
                            range_int<0, 64> bit;
                            if (!bit.try_set(group))
                                return fail(Issue::InvalidModel, id.to<StateId>());
                            internal_groups |= bit_mask_at<u64>(bit);
                        }
                    }
                }
                if (cyclic && !(always_enabled & ~internal_groups)) {
                    result.issue = Issue::Livelock;
                    result.witness = nodes[id.index()].state;
                    if (!cycle_trace(GraphId{id.to<StateId>()}, component))
                        result.trace_truncated = true;
                    return false;
                }
                advance(&component);
            }
        }
        return true;
    }
};

}  // namespace

Result check(const Model& model, Limits limits) {
    Explorer explorer{model, limits};
    if (explorer.init() && explorer.explore() && explorer.liveness()) explorer.result.ok = true;
    return explorer.result;
}

const char* issue_name(Issue issue) {
    switch (issue) {
        case Issue::None:
            return "None";
        case Issue::InvalidModel:
            return "InvalidModel";
        case Issue::OutOfMemory:
            return "OutOfMemory";
        case Issue::StateLimit:
            return "StateLimit";
        case Issue::EdgeLimit:
            return "EdgeLimit";
        case Issue::WorkLimit:
            return "WorkLimit";
        case Issue::UnsafeAction:
            return "UnsafeAction";
        case Issue::InvariantViolation:
            return "InvariantViolation";
        case Issue::ResourceLeak:
            return "ResourceLeak";
        case Issue::Deadlock:
            return "Deadlock";
        case Issue::Livelock:
            return "Livelock";
    }
    return "Unknown";
}

}  // namespace rut::verify
