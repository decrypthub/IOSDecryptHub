#include "../src/hooks/behavior/dh_network_stream_state.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    unsigned char prefix[8] = {0};
    DHNetStreamState state = {0};
    dh_net_stream_append(&state, prefix, sizeof(prefix), "abcX", 3, 4);
    dh_net_stream_append(&state, prefix, sizeof(prefix), "deX", 2, 3);
    assert(state.observed == 5 && state.kept == 5 && !memcmp(prefix,"abcde",5));
    assert(!state.eof && !state.truncated);
    puts("PASS short_reads only original returned bytes copied");
    dh_net_stream_append(&state, prefix, sizeof(prefix), NULL, 0, 0);
    assert(!state.eof);
    dh_net_stream_append(&state, prefix, sizeof(prefix), "fghijk", 6, 6);
    assert(state.observed == 11 && state.kept == 8 && state.truncated && !memcmp(prefix,"abcdefgh",8));
    puts("PASS bounded_large_stream prefix=8 observed=11 truncated=true");
    dh_net_stream_append(&state, prefix, sizeof(prefix), NULL, 0, 99);
    assert(state.eof);
    puts("PASS zero_length_read_not_eof real_zero_read_is_eof");
    DHNetStreamState retry = {0}; unsigned char retryPrefix[8] = {0};
    dh_net_stream_append(&retry, retryPrefix, sizeof(retryPrefix), "retry", 5, 5);
    assert(retry.observed == 5 && retry.kept == 5 && !retry.eof && !memcmp(retryPrefix,"retry",5));
    assert(state.observed == 11 && !memcmp(prefix,"abcdefgh",8));
    puts("PASS retry_attempts_independent no_concatenated_body");
    dh_net_stream_append(&retry, retryPrefix, sizeof(retryPrefix), NULL, -1, 7);
    assert(retry.read_error && retry.observed == 5 && retry.kept == 5);
    puts("PASS read_error preserves_partial_bytes");
    DHNetStreamState overflow = {.observed=UINT64_MAX-1};
    dh_net_stream_append(&overflow, NULL, 0, "abcd", 4, 4);
    assert(overflow.observed == UINT64_MAX && overflow.counter_overflow && overflow.truncated);
    puts("PASS counter_saturates no_wrap");
    DHNetStreamState invalid = {0};
    dh_net_stream_append(&invalid, prefix, sizeof(prefix), "a", 2, 1);
    assert(invalid.invalid_result && !invalid.observed && !invalid.kept);
    puts("PASS invalid_reader_result never_overreads");
    DHNetStreamState big = {0}; unsigned char *large=malloc(1024*1024), head[64]; assert(large);
    memset(large,0xa5,1024*1024);
    for(unsigned i=0;i<128;i++) dh_net_stream_append(&big,head,sizeof(head),large,1024*1024,1024*1024);
    assert(big.observed==128ULL*1024*1024 && big.kept==64 && big.truncated && head[63]==0xa5);
    free(large);
    puts("PASS 128_MiB_stream retains_64_bytes");
    puts("PORTABLE_STATE_ONLY 8/8 (not iOS hook acceptance)");
    return 0;
}
