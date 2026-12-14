#include "rut/compiler/concurrency_verifier.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"

namespace rut::verify {
namespace {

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
    static constexpr i64 kMaxStates = 1LL << 20;
    static constexpr i64 kMaxEdges = 1LL << 24;
    static constexpr i64 kMaxActions = 1LL << 20;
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
    using ActionCount = range_int<0, kMaxActions + 1>;
    using LocationCount = range_int<0, kMaxLocations + 1>;
    using StateId = decltype(Node::parent);
    using GraphId = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using ActionId = decltype(Model::action_count);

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
    range_int<1, kMaxActors + 1> actor_limit{};
    StateCount state_limit{};
    EdgeCount edge_limit{};
    ActionCount action_limit{};
    range_int<0, kMaxInvariants + 1> invariant_limit{};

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
        if (nodes && scratch && state < result.state_count) {
            result.witness = nodes[state].state;
            if (!prefix(GraphId{state})) result.trace_truncated = true;
        }
        return false;
    }

    void append(u32 action, u32 state) {
        range_int<0, Result::kMaxTrace> slot;
        if (!slot.try_set(result.trace_count)) {
            result.trace_truncated = true;
            return;
        }
        slot.at(result.trace) = {action, nodes[state].state};
        result.trace_count = (slot + range_constant<1>()).to<decltype(result.trace_count)>();
    }

    [[nodiscard]] bool prefix(GraphId state) {
        StateCount count;
        for (auto at = state.to<StateId>(); at != kNoIndex; at = nodes[at].parent) {
            if (at >= result.state_count || !push(scratch, &count, at)) return false;
        }
        while (count != 0) {
            StateId at = 0;
            if (!pop(scratch, &count, &at)) return false;
            append(nodes[at].parent_action, at);
        }
        return true;
    }

    bool init() {
        if (!actor_limit.try_set(model.actor_count) || (model.action_count && !model.actions) ||
            (model.invariant_count && !model.invariants) || !limits.states ||
            !action_limit.try_set(model.action_count) ||
            !invariant_limit.try_set(model.invariant_count) ||
            !state_limit.try_set(limits.states) || !limits.edges ||
            !edge_limit.try_set(limits.edges))
            return fail(Issue::InvalidModel);
        LocationCount locations;
        for (range_int<0, kMaxActors + 1> a; a < actor_limit.value(); advance(&a)) {
            const auto& actor = model.actors[a.index()];
            if (!actor.location_count || actor.initial >= actor.location_count ||
                actor.terminal >= actor.location_count)
                return fail(Issue::InvalidModel);
            bases[a.index()] = locations.to<decltype(Node::parent)>();
            if (!locations.try_set((locations + range_int{actor.location_count}).value()))
                return fail(Issue::InvalidModel);
        }
        for (ActionCount i; i < action_limit.value(); advance(&i)) {
            const auto& action = model.actions[i.index()];
            if (action.actor >= model.actor_count ||
                action.from >= model.actors[action.actor].location_count ||
                action.to >= model.actors[action.actor].location_count ||
                action.from == model.actors[action.actor].terminal ||
                (action.fairness != kNoFairness && action.fairness >= 64) ||
                (action.guard_set & action.guard_clear) || (action.set & action.clear) ||
                (action.assert_set & action.assert_clear))
                return fail(Issue::InvalidModel);
        }
        for (range_int<0, kMaxInvariants + 1> i; i < invariant_limit.value(); advance(&i)) {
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
        action_next = arena.alloc_array<ActionId>(action_limit);
        stack = arena.alloc_array<StateId>(state_limit);
        scratch = arena.alloc_array<StateId>(state_limit);
        path_parent = arena.alloc_array<StateId>(state_limit);
        path_action = arena.alloc_array<ActionId>(state_limit);
        frames = arena.alloc_array<Frame>(state_limit);
        if (!nodes || !edges || !table || !action_heads || (model.action_count && !action_next) ||
            !stack || !scratch || !path_parent || !path_action || !frames)
            return fail(Issue::OutOfMemory);
        for (LocationCount i; i < locations.value(); advance(&i))
            action_heads[i.index()] = kNoIndex;
        // Preserve input order in each location's successor list.
        ActionCount remaining = action_limit;
        while (remaining != 0) {
            range_int<1, kMaxActions + 1> nonempty;
            if (!nonempty.try_set(remaining.value())) return fail(Issue::InvalidModel);
            const auto i = nonempty - range_constant<1>();
            remaining = i;
            const auto& action = model.actions[i.index()];
            range_int<0, kMaxLocations> location;
            if (!location.try_set(
                    (range_int{bases[action.actor]} + range_int{action.from}).value()))
                return fail(Issue::InvalidModel);
            action_next[i.index()] = action_heads[location.index()];
            action_heads[location.index()] = i.to<ActionId>();
        }
        return true;
    }

    u64 hash(const State& state) const {
        u64 value = state.bits ^ 0x9e3779b97f4a7c15ull;
        for (u32 a = 0; a < model.actor_count; ++a)
            value = (value ^ state.locations[a]) * 0x100000001b3ull;
        value ^= value >> 33;
        value *= 0xff51afd7ed558ccdull;
        return value ^ (value >> 33);
    }

    bool equal(const State& a, const State& b) const {
        if (a.bits != b.bits) return false;
        for (u32 i = 0; i < model.actor_count; ++i)
            if (a.locations[i] != b.locations[i]) return false;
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
        for (range_int<0, kMaxActors + 1> a; a < actor_limit.value(); advance(&a))
            initial.locations[a.index()] = model.actors[a.index()].initial;
        if (intern(initial, kNoIndex, kNoIndex) == kNoIndex) return fail(Issue::StateLimit);
        for (StateCount position; position < result.state_count; advance(&position)) {
            const auto id = position.to<StateId>();
            Node& node = nodes[position.index()];
            for (range_int<0, kMaxInvariants + 1> i; i < invariant_limit.value(); advance(&i)) {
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
            for (range_int<0, kMaxActors + 1> a; a < actor_limit.value(); advance(&a))
                terminal &= node.state.locations[a.index()] == model.actors[a.index()].terminal;
            if (terminal) {
                if (node.state.bits & model.terminal_clear) return fail(Issue::ResourceLeak, id);
                node.terminal = true;
                continue;
            }
            for (range_int<0, kMaxActors + 1> a; a < actor_limit.value(); advance(&a)) {
                range_int<0, kMaxLocations> location;
                if (!location.try_set(
                        (range_int{bases[a.index()]} + range_int{node.state.locations[a.index()]})
                            .value()))
                    return fail(Issue::InvalidModel, id);
                for (auto i = action_heads[location.index()]; i != kNoIndex; i = action_next[i]) {
                    const Action& action = model.actions[i];
                    if (!take_work()) return fail(Issue::WorkLimit, id, i);
                    if ((node.state.bits & action.guard_set) != action.guard_set ||
                        (node.state.bits & action.guard_clear))
                        continue;
                    if ((node.state.bits & action.assert_set) != action.assert_set ||
                        (node.state.bits & action.assert_clear))
                        return fail(Issue::UnsafeAction, id, i);
                    range_int<0, kMaxEdges> edge_slot;
                    if (!edge_slot.try_set(result.edge_count) || edge_slot >= edge_limit.value())
                        return fail(Issue::EdgeLimit, id, i);
                    State next = node.state;
                    next.locations[a.index()] = action.to;
                    next.bits = (next.bits & ~action.clear) | action.set;
                    const auto kTarget = intern(next, id, i);
                    if (kTarget == kNoIndex) return fail(Issue::StateLimit, id, i);
                    Edge& edge = edges[edge_slot.index()];
                    result.edge_count =
                        (edge_slot + range_constant<1>()).to<decltype(result.edge_count)>();
                    edge = {kTarget, i, node.head};
                    node.head = edge_slot.to<decltype(node.head)>();
                    if (action.fairness != kNoFairness) {
                        range_int<0, 64> group;
                        if (!group.try_set(action.fairness))
                            return fail(Issue::InvalidModel, id, i);
                        node.enabled |= u64{1} << group.value();
                    }
                }
            }
            if (node.head == kNoIndex) return fail(Issue::Deadlock, id);
        }
        return true;
    }

    // Connect two vertices within an SCC, recording an actual executable path.
    [[nodiscard]] bool connect(GraphId from_id, GraphId to_id, GraphId component_id) {
        const auto from = from_id.to<StateId>();
        const auto to = to_id.to<StateId>();
        const auto component = component_id.to<decltype(Node::component)>();
        if (from == to) return true;
        if (from >= result.state_count || to >= result.state_count) return false;
        for (StateCount i; i < result.state_count; advance(&i)) path_parent[i.index()] = kNoIndex;
        StateCount begin;
        StateCount end;
        if (!push(scratch, &end, from)) return false;
        path_parent[from] = from;
        while (begin < end.value() && path_parent[to] == kNoIndex) {
            const auto at = scratch[begin.index()];
            advance(&begin);
            for (auto e = nodes[at].head; e != kNoIndex; e = edges[e].next) {
                const auto target = edges[e].target;
                if (nodes[target].component != component || path_parent[target] != kNoIndex)
                    continue;
                path_parent[target] = at;
                path_action[target] = edges[e].action;
                if (!push(scratch, &end, target)) return false;
            }
        }
        if (path_parent[to] == kNoIndex) return false;
        StateCount count;
        for (auto at = to; at != from; at = path_parent[at]) {
            if (at >= result.state_count || !push(scratch, &count, at)) return false;
        }
        while (count != 0) {
            StateId at = 0;
            if (!pop(scratch, &count, &at)) return false;
            append(path_action[at], at);
        }
        return true;
    }

    [[nodiscard]] bool cycle_trace(GraphId root_id, GraphId component_id) {
        const auto root = root_id.to<StateId>();
        const auto component = component_id.to<decltype(Node::component)>();
        if (!prefix(root_id)) return false;
        range_int<1, Result::kMaxTrace + 1> nonempty;
        result.cycle_start =
            !result.trace_truncated && nonempty.try_set(result.trace_count)
                ? (nonempty - range_constant<1>()).to<decltype(result.cycle_start)>()
                : kNoIndex;
        auto at = root;
        // Include a witness for every fairness group: an internal action or a
        // state where that group is disabled. Touring them yields a fair lasso.
        for (range_int<0, 65> position; position < 64; advance(&position)) {
            range_int<0, 64> group;
            if (!group.try_set(position.value())) return false;
            if (!(model.weak_fairness & (u64{1} << group.value()))) continue;
            StateId chosen_node = kNoIndex;
            decltype(Edge::next) chosen_edge = kNoIndex;
            for (StateCount id; id < result.state_count && chosen_edge == kNoIndex; advance(&id)) {
                if (nodes[id.index()].component != component) continue;
                if (!(nodes[id.index()].enabled & (u64{1} << group.value())))
                    chosen_node = id.to<StateId>();
                for (auto e = nodes[id.index()].head; e != kNoIndex; e = edges[e].next) {
                    if (nodes[edges[e].target].component == component &&
                        group == model.actions[edges[e].action].fairness) {
                        chosen_node = id.to<StateId>();
                        chosen_edge = e;
                        break;
                    }
                }
            }
            if (!connect(GraphId{at}, GraphId{chosen_node}, component_id)) return false;
            at = chosen_node;
            if (chosen_edge != kNoIndex) {
                at = edges[chosen_edge].target;
                append(edges[chosen_edge].action, at);
            }
        }
        // Even a cycle with no fairness obligations needs one non-empty step.
        for (auto e = nodes[at].head; e != kNoIndex; e = edges[e].next) {
            if (nodes[edges[e].target].component != component) continue;
            append(edges[e].action, edges[e].target);
            at = edges[e].target;
            break;
        }
        return connect(GraphId{at}, root_id, component_id);
    }

    bool liveness() {
        StateCount sequence;
        StateCount stack_count;
        StateCount component;
        for (StateCount position; position < result.state_count; advance(&position)) {
            const auto root = position.to<StateId>();
            if (nodes[root].terminal || nodes[root].index != kNoIndex) continue;
            StateCount depth;
            nodes[root].index = nodes[root].low = sequence.to<decltype(Node::index)>();
            advance(&sequence);
            nodes[root].active = true;
            if (!push(stack, &stack_count, root) ||
                !push(frames, &depth, Frame{root, nodes[root].head}))
                return fail(Issue::StateLimit, root);
            while (depth != 0) {
                range_int<1, kMaxStates + 1> nonempty;
                if (!nonempty.try_set(depth.value())) return fail(Issue::StateLimit, root);
                const auto frame_index = nonempty - range_constant<1>();
                Frame& frame = frames[frame_index.index()];
                Node& node = nodes[frame.node];
                if (frame.next != kNoIndex) {
                    const auto target = edges[frame.next].target;
                    frame.next = edges[frame.next].next;
                    if (nodes[target].terminal) continue;
                    if (nodes[target].index == kNoIndex) {
                        nodes[target].index = nodes[target].low =
                            sequence.to<decltype(Node::index)>();
                        advance(&sequence);
                        nodes[target].active = true;
                        if (!push(stack, &stack_count, target) ||
                            !push(frames, &depth, Frame{target, nodes[target].head}))
                            return fail(Issue::StateLimit, target);
                    } else if (nodes[target].active && nodes[target].index < node.low) {
                        node.low = nodes[target].index;
                    }
                    continue;
                }
                const auto id = frame.node;
                depth = frame_index;
                if (nonempty.try_set(depth.value())) {
                    const auto parent = nonempty - range_constant<1>();
                    auto& parent_node = nodes[frames[parent.index()].node];
                    if (node.low < parent_node.low) parent_node.low = node.low;
                }
                if (node.low != node.index) continue;
                const StateCount old_count = stack_count;
                u64 always_enabled = model.weak_fairness;
                StateId member = kNoIndex;
                do {
                    if (!pop(stack, &stack_count, &member)) return fail(Issue::StateLimit, id);
                    nodes[member].active = false;
                    nodes[member].component = component.to<decltype(Node::component)>();
                    always_enabled &= nodes[member].enabled;
                } while (member != id);
                u64 internal_groups = 0;
                bool cyclic = (old_count - stack_count).value() > 1;
                for (StateCount i = stack_count; i < old_count.value(); advance(&i)) {
                    const auto current = stack[i.index()];
                    for (auto e = nodes[current].head; e != kNoIndex; e = edges[e].next) {
                        if (component != nodes[edges[e].target].component) continue;
                        cyclic |= edges[e].target == current;
                        const auto group = model.actions[edges[e].action].fairness;
                        if (group != kNoFairness) {
                            range_int<0, 64> bit;
                            if (!bit.try_set(group)) return fail(Issue::InvalidModel, id);
                            internal_groups |= u64{1} << bit.value();
                        }
                    }
                }
                if (cyclic && !(always_enabled & ~internal_groups)) {
                    result.issue = Issue::Livelock;
                    result.witness = nodes[id].state;
                    if (!cycle_trace(GraphId{id}, component)) result.trace_truncated = true;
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
