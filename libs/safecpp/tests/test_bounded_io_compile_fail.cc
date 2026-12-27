#include "safecpp/bounded_io.h"

using namespace safecpp;

void unchecked(i64 count) {
    u8 buffer[8]{};
    u8 bytes[4]{};
    bounded_reader reader(buffer);
    bounded_writer writer(buffer);
    // expected-error@+1 {{ignoring return value}}
    reader.try_limit(count);
    // expected-error@+1 {{ignoring return value}}
    reader.try_read(bytes, count);
    // expected-error@+1 {{ignoring return value}}
    writer.try_limit(count);
    // expected-error@+1 {{ignoring return value}}
    writer.try_write(bytes, count);
    // expected-error@+1 {{ignoring return value}}
    reader.remaining();
    // expected-error@+1 {{ignoring return value}}
    writer.remaining();
}

void reject_copy_and_rvalue(bounded_reader& r, bounded_writer& w) {
    // expected-error@+1 {{call to deleted constructor}}
    bounded_reader r2(r);
    // expected-error@+1 {{call to deleted constructor}}
    bounded_writer w2(w);
    (void)r2;
    (void)w2;
}

bounded_reader dangling() {
    u8 buffer[8]{};
    // expected-error@+1 {{stack memory associated with local variable 'buffer'}}
    return bounded_reader(buffer);
}

bounded_writer dangling_writer() {
    u8 buffer[8]{};
    // expected-error@+1 {{stack memory associated with local variable 'buffer'}}
    return bounded_writer(buffer);
}
