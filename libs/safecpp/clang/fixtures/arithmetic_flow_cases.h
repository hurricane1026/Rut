#pragma once

// These cases run in both C and C++. The destination is checked after
// selecting the value, even when each individual operation is safe.
unsigned char flow_choice(int flag, unsigned word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return flag ? word / 2 : 0u;
}

unsigned char flow_other_arm(int flag, unsigned word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return flag ? 0u : word % 257;
}

unsigned char flow_choice_fits(int flag, unsigned word) {
    return flag ? word % 256 : 255u;
}

signed char flow_signed_choice(int flag, unsigned char byte) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return flag ? -byte : 0;
}

signed char flow_signed_choice_fits(int flag, unsigned char byte) {
    return flag ? -(byte % 129) : 127;
}

unsigned char flow_comma(unsigned word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return ((void)word, word >> 1);
}

unsigned char flow_comma_fits(unsigned word) {
    return ((void)word, word >> 24);
}

unsigned char flow_captured_choice(int flag, unsigned word) {
    const unsigned quotient = word / 2;
    const unsigned long long copy = quotient;
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return flag ? copy : 0;
}

unsigned char flow_captured_choice_fits(int flag, unsigned word) {
    const unsigned remainder = word % 256;
    const unsigned long long copy = remainder;
    return flag ? copy : 0;
}

unsigned char flow_widened(unsigned word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return (unsigned long long)(word / 2);
}

// A discarded result or an arithmetic condition does not supply the value.
unsigned char flow_discarded(unsigned word, unsigned other) {
    return ((void)(word / 2), other);
}

unsigned char flow_condition(unsigned word, unsigned other) {
    return word % 2 ? other : 0u;
}

unsigned char flow_gnu_choice(unsigned word) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return (word / 2) ?: 0u;
}

unsigned char flow_gnu_choice_fits(unsigned word) {
    return (word % 256) ?: 0u;
}

unsigned char flow_assignment(unsigned word, unsigned other) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return (other = word / 2);
}

unsigned char flow_assignment_fits(unsigned word, unsigned other) {
    return (other = word % 256);
}

unsigned char flow_deep_comma(unsigned x) {
    // expected-warning@+1 {{integer arithmetic result may not fit the destination}}
    return ((void)x,
            ((void)x,
             ((void)x,
              ((void)x,
               ((void)x,
                ((void)x,
                 ((void)x,
                  ((void)x, ((void)x, ((void)x, ((void)x, ((void)x, ((void)x, x / 2)))))))))))));
}
