## (no ID)

- connections: 29714
- commands: {"APPEND": 11377, "CHECK": 48, "CLOSE": 5, "COPY": 3421, "CREATE": 52, "DELETE": 53, "EXAMINE": 25, "EXPUNGE": 29617, "FETCH": 71981, "ID": 1, "IDLE": 1, "LIST": 44389, "LOGIN": 29711, "LOGOUT": 29693, "LSUB": 38, "MOVE": 2, "NOOP": 14, "RENAME": 2, "SEARCH": 143, "SELECT": 29664, "STATUS": 14819, "STORE": 20654, "SUBSCRIBE": 3, "UID COPY": 2, "UID EXPUNGE": 1, "UID FETCH": 14, "UID MOVE": 2, "UID SEARCH": 28, "UID STORE": 5, "UNSUBSCRIBE": 7}
- unparsed lines (crate gaps or client bugs): {}
- parsed but refused (BAD): {}
- SELECT/EXAMINE per mailbox: {"!#$&'+,-.0123456789:;<=>?@^_`|[}": 1, "Archive": 9434, "Drafts": 3, "INBOX": 20202, "Junk": 3, "Sent": 3, "Trash": 6, "imaptest": 32, "imaptest2": 4, "~foo": 1}
- FETCH answered for every message of a mailbox, with content: {"Archive": 1, "INBOX": 3, "imaptest": 46}
- FETCH answered for every message of a mailbox, flags only: {"Archive": 4, "INBOX": 2, "Trash": 1, "imaptest": 11, "imaptest2": 2}
- per hour (UTC): SELECT/EXAMINE, whole content fetches, whole flags fetches
  - 2026-12-20 10: 29689 50 20
- IDLE commands: 1
- APPEND per mailbox: {"Archive": 1167, "INBOX": 10106, "imaptest": 102, "imaptest2": 1, "imaptestnonexistent": 1}; repeated Message-ID: {}
- flags removed with -FLAGS: {"$Label1": 485, "$Label2": 512, "$Label3": 472, "$Label4": 509, "$Label5": 500, "\\Answered": 991, "\\Draft": 982, "\\Flagged": 994, "\\Seen": 994}
- expunge fates: {"destroyed": 1, "draft_superseded": 0, "kept": 4676, "to_trash": 11306}
- junk keywords set or cleared (0):
- COPY or MOVE into Junk (0):
- COPY or MOVE out of Junk (0):

