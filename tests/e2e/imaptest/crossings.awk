# Passes on what imaptest said in a run, without the complaints that a client of
# the other run explains: both change the same messages, each from a Mailbox of
# its own. A STORE is answered with the flags as they are, so a flag it set may
# be gone again when somebody else takes it away at that moment. imaptest gives
# each flag to one client of a run, knows nothing of the other run, and says that
# the STORE did not do it. Such a complaint is left out if a STORE of the other
# run undoes that very flag and was under way at the same time; any other stays,
# since a change may be lost then.
#
# Reads the raw logs of the run with `kind=own`, those of the other one with
# `kind=other`, and what imaptest said with `kind=said`.

# Whether the list of flags of the STORE `key` has `flag`.
function names(key, flag) {
  return index(flags[key], " " flag " ") > 0
}

# Whether `key` leaves `flag` set: 1, or 0 when it leaves it off. -1 when it does
# not touch it.
function leaves(key, flag) {
  if (action[key] == "FLAGS")
    return names(key, flag)
  if (!names(key, flag))
    return -1
  return action[key] == "+FLAGS"
}

function is_undone(own, flag, key, wanted, left) {
  wanted = leaves(own, flag)
  if (wanted < 0)
    return 0
  for (key in start) {
    if (key !~ /^other / || start[key] > end[own])
      continue
    if ((key in end) && end[key] < start[own])
      continue
    left = leaves(key, flag)
    if (left >= 0 && left != wanted)
      return 1
  }
  return 0
}

kind != "said" && $2 == "O:" && $4 == "STORE" {
  key = kind " " $3
  start[key] = $1 + 0
  action[key] = $6
  sub(/\.SILENT$/, "", action[key])
  list = tolower($0)
  sub(/\r$/, "", list)
  sub(/^.* store [^ ]* [^ ]* /, "", list)
  gsub(/[()]/, "", list)
  flags[key] = " " list " "
  next
}

kind != "said" {
  if ($2 == "I:" && ((kind " " $3) in start))
    end[kind " " $3] = $1 + 0
  next
}

/STORE didn.t update / {
  # `... (expunged=no): 5.16412 OK Done`
  tag = $0
  sub(/^.*\(expunged=[^)]*\): /, "", tag)
  sub(/ .*/, "", tag)
  own = "own " tag
  if (own in end) {
    about = $0
    sub(/^.*STORE didn.t update /, "", about)
    if (about ~ /^keyword /) {
      split(about, words, " ")
      if (is_undone(own, tolower(words[2])))
        next
    } else {
      count = split("\\answered \\flagged \\deleted \\seen \\draft", system_flags, " ")
      for (i = 1; i <= count; i++)
        if (is_undone(own, system_flags[i]))
          next
    }
  }
}

{ print }
