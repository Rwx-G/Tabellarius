# Required by the scripts that ask one nameserver, over TCP: a DKIM record of an
# RSA key may not fit in a datagram.
use strict;
use warnings;
use IO::Socket::INET;

# <domain> as a DNS message has it.
sub wire {
    my ($domain) = @_;
    return join('', map { pack('C/a*', $_) } split(/\./, $domain)) . "\0";
}

# What <server> answers to <message>.
sub ask {
    my ($server, $message) = @_;
    local $SIG{ALRM} = sub { die "$server does not answer\n" };
    alarm 10;
    my $socket = IO::Socket::INET->new(PeerAddr => $server, PeerPort => 53, Proto => 'tcp')
        or die "no socket to $server: $!\n";
    print $socket pack('n/a*', $message) or die "not sent to $server: $!\n";
    $socket->flush;
    my $read = sub {
        my ($length) = @_;
        my $bytes = '';
        while (length $bytes < $length) {
            read($socket, $bytes, $length - length $bytes, length $bytes)
                or die "$server cut its answer\n";
        }
        return $bytes;
    };
    my $answer = $read->(unpack('n', $read->(2)));
    alarm 0;
    return $answer;
}

1;
