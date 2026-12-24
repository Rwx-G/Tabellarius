# What imaptest says of one script, as one line for each fault or for what it
# skipped: the names of divergences.tsv. The variable `name` is that of the
# script and `status` the status imaptest ended with.
#
# A failed command is told by its number, with the message and with the answer of
# the server that comes closest to what is expected: another wrong answer to the
# same command is another fault. A script says the same each time, but for what
# comes from the clock: a number of nine digits or more is an N.

function end_of_command() {
  if (command != "")
    print name " " command ": " message (answer == "" ? "" : ": " answer)
  command = message = answer = ""
}

function without_times(text) {
  gsub(/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]+/, "N", text)
  return text
}

{ sub(/\r$/, "") }

/^\*\*\* Test / {
  end_of_command()
  faults++
  if (match($0, /command [0-9]+\/[0-9]+/)) {
    command = substr($0, RSTART, RLENGTH)
    sub(/\/.*/, "", command)
    message = "no message"
  } else
    print name ": " without_times(substr($0, 10))
  next
}

command != "" && /^ - failed: / {
  message = without_times(substr($0, 12))
  sub(/:$/, "", message)
  next
}

command != "" && /^ - best match: / { answer = without_times(substr($0, 16)) }
command != "" && /^Reply: / { answer = without_times(substr($0, 8)) }

/^(Error|Panic|Fatal|Warning): / {
  faults++
  text = $0
  sub(/[^ ]*@[^ ]*: /, "", text)
  print name ": " without_times(text)
}

/^[0-9]+ test groups: / {
  groups = $1
  skipped = $6
}

END {
  end_of_command()
  if (status != 0 && status != 2)
    print name ": status " status
  else if (status == 2 && !faults)
    print name ": status 2, with no fault told"
  if (!groups)
    print name ": ended early"
  if (skipped > 0)
    print "skipped: " name ", " skipped " of " groups
}
