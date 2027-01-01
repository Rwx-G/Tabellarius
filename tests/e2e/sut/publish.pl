# usage: perl publish.pl <nameserver> <zone> <name> <text>...
#
# Has one TXT record at <name>, of the strings <text>, in <zone> on the one
# <nameserver>, by a dynamic update (RFC 2136). Whatever was there goes in the same
# update, so that neither the order of the tests nor a second run matters. No
# resolver keeps it (TTL 0): one would answer with the record of an earlier test.
use strict;
use warnings;
use FindBin;
require "$FindBin::Bin/ask.pl";

my ($server, $zone, $name, @texts) = @ARGV;
die "usage: publish.pl <nameserver> <zone> <name> <text>...\n" unless @texts;

my ($id, $update, $soa, $txt, $in, $any, $ttl) = (28, 5 << 11, 6, 16, 1, 255, 0);
my $answer = ask($server, pack('n6', $id, $update, 1, 0, 2, 0)
    . wire($zone) . pack('n2', $soa, $in)
    # Of the class ANY and empty: the whole set (section 2.5.2).
    . wire($name) . pack('n2 N n', $txt, $any, 0, 0)
    . wire($name) . pack('n2 N n/a*', $txt, $in, $ttl, join('', map { pack('C/a*', $_) } @texts)));
my (undef, $flags) = unpack('n2', $answer);
my $code = $flags & 15;
die "$server refuses the update: code $code\n" if $code;
