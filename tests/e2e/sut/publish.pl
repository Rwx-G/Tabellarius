# usage: perl publish.pl <nameserver> <zone> <name> <text>
#
# Adds the TXT record <name> <text> to <zone> on the one <nameserver>, by a
# dynamic update (RFC 2136).
use strict;
use warnings;
use IO::Socket::INET;

my ($server, $zone, $name, $text) = @ARGV;
die "usage: publish.pl <nameserver> <zone> <name> <text>\n" unless defined $text;

sub wire {
    my ($domain) = @_;
    return join('', map { pack('C/a*', $_) } split(/\./, $domain)) . "\0";
}

my ($id, $update, $soa, $txt, $in, $ttl) = (28, 5 << 11, 6, 16, 1, 300);
my $message = pack('n6', $id, $update, 1, 0, 1, 0)
    . wire($zone) . pack('n2', $soa, $in)
    . wire($name) . pack('n2 N n/a*', $txt, $in, $ttl, pack('C/a*', $text));

my $socket = IO::Socket::INET->new(PeerAddr => $server, PeerPort => 53, Proto => 'udp')
    or die "no socket to $server: $!\n";
$socket->send($message) or die "not sent to $server: $!\n";
local $SIG{ALRM} = sub { die "$server does not answer\n" };
alarm 10;
defined $socket->recv(my $answer, 512) or die "$server does not answer: $!\n";
my (undef, $flags) = unpack('n2', $answer);
my $code = $flags & 15;
die "$server refuses the update: code $code\n" if $code;
