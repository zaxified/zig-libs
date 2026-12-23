# Window curves of ngtcp2

`cubic_curve.c` drives the congestion controller of [ngtcp2](https://github.com/ngtcp2/ngtcp2) (CUBIC with
HyStart++) over a scripted link and prints the window as Zig literals: the `curves` of `src/cubic_vectors.zig`.
The curves in the tree come from ngtcp2 `560ed2ec` (v1.27.0). `src/congestion_vectors_test.zig` runs the same
link with our controller and asks for a difference of at most 1 %.

    git clone https://github.com/ngtcp2/ngtcp2 <checkout>
    ./build.sh <checkout> <scratch directory> > curves.txt

Needs a C compiler and nothing else; no TLS library is linked. After a change of the scenarios paste the output
between `pub const curves = [_]Curve{` and `};` and run `zig fmt`.

What the script leaves out, so that the comparison is about the window and not about the packets: the model hands the
controller the numbers that loss detection would give it. The delivery rate sample is set to a value that does not
limit: ngtcp2 uses it to lower the slow start threshold of a sender that fills less than half its window.
