# usage: perl txt.pl <nameserver> <name>
#
# Prints each TXT record <nameserver> has at <name> on a line, its strings joined
# as a receiver joins them.
use strict;
use warnings;
use FindBin;
require "$FindBin::Bin/ask.pl";

my ($server, $name) = @ARGV;
die "usage: txt.pl <nameserver> <name>\n" unless defined $name;

my ($id, $txt, $in) = (29, 16, 1);
my $question = wire($name) . pack('n2', $txt, $in);
my $answer = ask($server, pack('n6', $id, 0, 1, 0, 0, 0) . $question);
my (undef, $flags, undef, $records) = unpack('n4', $answer);
die "$server answers with code " . ($flags & 15) . "\n" if $flags & 15;
my $at = 12 + length $question;
for (1 .. $records) {
    # The name of a record is a pointer to the question, or the name again.
    $at += (ord(substr($answer, $at, 1)) & 0xc0) == 0xc0 ? 2 : length wire($name);
    my ($type, undef, undef, $data) = unpack('n2 N n/a*', substr($answer, $at));
    $at += 10 + length $data;
    print join('', unpack('(C/a*)*', $data)), "\n" if $type == $txt;
}
