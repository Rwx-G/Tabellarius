# usage: perl publish.pl <nameserver> <zone> <name> <text>...
#
# Adds a TXT record at <name>, of the strings <text>, to <zone> on the one
# <nameserver>, by a dynamic update (RFC 2136).
use strict;
use warnings;
use FindBin;
require "$FindBin::Bin/ask.pl";

my ($server, $zone, $name, @texts) = @ARGV;
die "usage: publish.pl <nameserver> <zone> <name> <text>...\n" unless @texts;

my ($id, $update, $soa, $txt, $in, $ttl) = (28, 5 << 11, 6, 16, 1, 300);
my $answer = ask($server, pack('n6', $id, $update, 1, 0, 1, 0)
    . wire($zone) . pack('n2', $soa, $in)
    . wire($name) . pack('n2 N n/a*', $txt, $in, $ttl, join('', map { pack('C/a*', $_) } @texts)));
my (undef, $flags) = unpack('n2', $answer);
my $code = $flags & 15;
die "$server refuses the update: code $code\n" if $code;
