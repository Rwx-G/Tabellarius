# An account written before its mail was counted

`data/` is the data directory of a server with one account, `user01@example.org`, that the build of commit `8029f7e` wrote. `tests/older_account.rs` copies it and opens the copy: accounts like this one exist, and their databases get the tables of story 3.7 when they are opened.

It was made once by a program that used the code of that commit and nothing else: `support::start` and `support::add_account` at 1796515200000 (Unix milliseconds) by a manual clock, five calls to `Delivery::deliver`, then a close. The messages have a null `Return-Path` and are received one millisecond after another. The fifth has the bytes of the first, so the five share four blobs. The test writes the text of each one, and the sizes it expects from that.

The files are sealed under the test key of `tabellarius_store::test_families`, so they hold no secret. They are never made again: a database that a later build wrote would not be an older one.
