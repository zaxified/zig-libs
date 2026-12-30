# ngtcp2's BBR on a scripted link

`bbr_curve.c` drives the BBR of [ngtcp2](https://github.com/ngtcp2/ngtcp2) (version 3 of the algorithm,
`lib/ngtcp2_bbr.c`, with its delivery rate sampler `lib/ngtcp2_rst.c`) over a scripted bottleneck and prints
`src/bbr_vectors.zig`: for each scenario the state of the controller, its window and the rate it takes the path
to have, sampled at regular times. `src/congestion_bbr_vectors_test.zig` runs the same link with our controller.
The file in the tree comes from ngtcp2 v1.27.0.

    git clone --branch v1.27.0 --depth 1 https://github.com/ngtcp2/ngtcp2 <checkout>
    ./build.sh <checkout> <scratch directory> > ../../src/bbr_vectors.zig
    zig fmt ../../src/bbr_vectors.zig

Needs a C compiler and nothing else; no TLS library is linked.

The link is written twice, here and in `src/congestion_bbr_link.zig`, statement for statement: a change of one is
a change of the other. A new scenario goes into `scenarios` here and comes out in the vector file.

What the two sides do not share is the unit of the pacing rate. ngtcp2 keeps the time per octet in 1/1024 ns,
our controller octets per second, and the link takes the time between two packets from octets per second on
both sides, so the two differ in the last digits. That is why the link has rates and round trips that are not
round numbers: two events never fall on the same nanosecond, and a difference of a nanosecond does not change
their order.

What the script leaves out: packet numbers, loss detection and the round trip estimate of a connection. The
link tells the controller which packet was lost and when, the way loss detection would.
