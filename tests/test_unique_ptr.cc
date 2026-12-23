#include "../testing/posix.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/unique_ptr.h"
#include "rut/runtime/arena.h"
#include "test.h"

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace rut;

namespace {

struct Item {
    bool* destroyed;
    i64 value;
    ~Item() { *destroyed = true; }
};

struct Slot {
    bool occupied = true;
    i64 value = 7;
};

void recycle(Slot* slot) noexcept {
    if (!slot->occupied) RUT_TRAP("Duplicate recycle");
    slot->occupied = false;
}

using PlainOwner = UniquePtr<Slot, recycle>;
using Owner = BorrowablePtr<Slot, recycle>;
using SlotBorrow = Borrow<Slot>;

static_assert(sizeof(UniquePtr<Slot>) == sizeof(void*));
static_assert(sizeof(PlainOwner) == sizeof(void*));
static_assert(sizeof(MappedUnique<Slot>) == sizeof(void*));
static_assert(sizeof(BorrowablePtr<Slot>) == 2 * sizeof(void*));
static_assert(sizeof(Owner) == 2 * sizeof(void*));
static_assert(sizeof(SlotBorrow) == sizeof(void*));
static_assert(!__is_constructible(PlainOwner, const PlainOwner&));
static_assert(!__is_constructible(PlainOwner, Owner&&));
static_assert(!__is_constructible(Owner, const Owner&));
static_assert(!__is_assignable(Owner&, const Owner&));
static_assert(__is_constructible(Owner, Owner&&));
static_assert(__is_assignable(Owner&, Owner&&));
static_assert(!__is_constructible(SlotBorrow, Slot*));
static_assert(!__is_constructible(SlotBorrow, const SlotBorrow&));
static_assert(!__is_constructible(SlotBorrow, SlotBorrow&&));

template <typename T>
concept CanBorrowTemporary = requires { T{}.borrow(); };
template <typename T>
concept CanWrite = requires(T& obj) { obj->value = 1; };

template <typename T>
concept CanBorrow = requires(const T& owner) { owner.borrow(); };

static_assert(!CanBorrow<UniquePtr<Slot>>);
static_assert(!CanBorrow<PlainOwner>);
static_assert(!CanBorrow<MappedUnique<Slot>>);
static_assert(CanBorrow<Owner>);
static_assert(!CanBorrowTemporary<Owner>);
static_assert(CanWrite<Owner>);
static_assert(!CanWrite<SlotBorrow>);

TEST(unique_ptr, arena_destroys_object_before_storage) {
    MmapArena arena;
    REQUIRE(arena.init(4096).has_value());
    bool destroyed = false;
    {
        auto owner = BorrowablePtr<Item>::adopt_in_place(arena.alloc_t<Item>(&destroyed, 41));
        REQUIRE(owner);
        owner->value = 42;
        const auto view = owner.borrow();
        CHECK_EQ(view->value, 42);
        CHECK(!destroyed);
    }
    CHECK(destroyed);
    arena.destroy();
}

TEST(unique_ptr, opt_in_transfers_object_and_disposer) {
    Slot slot;
    auto plain = PlainOwner::adopt(&slot);
    {
        auto owner = plain.into_borrowable();
        CHECK(!plain);
        CHECK(owner.get() == &slot);
        const auto view = owner.borrow();
        CHECK_EQ(view->value, 7);
        CHECK(slot.occupied);
    }
    CHECK(!slot.occupied);
    auto empty = plain.into_borrowable();
    CHECK(!empty);
}

TEST(unique_ptr, transfer_reset_and_replacement) {
    Slot first, second;
    {
        auto source = Owner::adopt(&first);
        auto destination = Owner::adopt(&second);
        destination = source.take();
        CHECK(!source);
        CHECK(!second.occupied);
        CHECK(first.occupied);
        auto final_owner = destination.take();
        CHECK(!destination);
        final_owner.reset();
        CHECK(!first.occupied);
        CHECK(!final_owner);
        final_owner.reset();
    }
    Slot* empty = nullptr;
    auto owner = Owner::adopt(empty);
    CHECK(!owner);
}

TEST(unique_ptr, mapped_move_replaces_and_destroys_once) {
    struct Counted {
        i64* count;
        ~Counted() { test::add_test_count(*count); }
    };
    i64 count = 0;
    {
        auto make = [&] { return Counted{&count}; };
        auto first = make_mapped<Counted>(make);
        auto second = make_mapped<Counted>(make);
        REQUIRE(first && second);
        CHECK_EQ(count, 0);
        auto* address = first.get();
        second = first.take();
        CHECK(first == nullptr);
        CHECK(second.get() == address);
        CHECK_EQ(count, 1);
    }
    CHECK_EQ(count, 2);
}

TEST(unique_ptr, mapped_storage_is_reinitialized_and_thread_local) {
    auto first = make_mapped<Slot>();
    REQUIRE(first);
    first->value = 42;
    auto concurrent = make_mapped<Slot>();
    REQUIRE(concurrent);
    CHECK(first.get() != concurrent.get());
    first.reset();
    auto replacement = make_mapped<Slot>();
    REQUIRE(replacement);
    CHECK_EQ(replacement->value, 7);
    replacement->value = 33;
    replacement.reset();

    bool initialized = false;
    pthread_t thread{};
    auto worker = [](void* data) -> void* {
        auto slot = make_mapped<Slot>();
        *reinterpret_cast<bool*>(data) = slot && slot->value == 7;
        return nullptr;
    };
    REQUIRE_EQ(pthread_create(&thread, nullptr, worker, &initialized), 0);
    REQUIRE_EQ(pthread_join(thread, nullptr), 0);
    CHECK(initialized);
    CHECK_EQ(concurrent->value, 7);
}

TEST(unique_ptr, nested_readers) {
    Slot slot;
    {
        auto owner = Owner::adopt(&slot);
        {
            const auto first = owner.borrow();
            {
                const auto second = owner.borrow();
                CHECK_EQ((*second).value, first->value);
            }
            CHECK_EQ(first->value, 7);
        }
        (*owner).value = 11;
        CHECK_EQ(slot.value, 11);
    }
    CHECK(!slot.occupied);
}

template <typename Action>
bool traps(Action action) {
    const pid_t child = fork();
    if (child == 0) {
        const rlimit no_core{};
        if (setrlimit(RLIMIT_CORE, &no_core) != 0) _exit(2);
        action();
        _exit(0);
    }
    if (child < 0) return false;
    int status = 0;
    return waitpid(child, &status, 0) == child && rut::test::is_signaled_wait_status(status) &&
           (WTERMSIG(status) == SIGILL || WTERMSIG(status) == SIGTRAP);
}

TEST(unique_ptr, rejects_conflicts) {
    Slot slot;
    auto owner = Owner::adopt(&slot);
    const auto first = owner.borrow();
    {
        const auto second = owner.borrow();
        CHECK_EQ(second->value, 7);
    }
    CHECK(traps([&] { [[maybe_unused]] auto result = owner.get(); }));
    CHECK(traps([&] { owner.reset(); }));
    CHECK(traps([&] { [[maybe_unused]] auto result = owner.take(); }));
    CHECK(traps([&] { owner = Owner{}; }));
    CHECK(traps([&] { owner->value = 8; }));
    CHECK(traps([&] { owner.~Owner(); }));
    CHECK(traps([] {
        Owner empty;
        [[maybe_unused]] auto result = empty.borrow();
    }));
    CHECK_EQ(first->value, 7);
}

}  // namespace

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
