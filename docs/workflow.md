# Workflows: what to use when, and why

pnp does several different jobs. This page goes through them as short stories: someone with a problem, what they
do with pnp, and why it works. Each story ends with the commands, and links to the page with the details.

| You want to... | Story |
|---|---|
| Keep your own files secret | [1. Encrypting a file](#1-encrypting-a-file), [2. The interactive mode](#2-the-interactive-mode) |
| Make sure no single stolen drive is enough | [3. Splitting a key into shares](#3-splitting-a-key-into-shares) |
| Slow down a thief who gets your key | [4. Locking a key with a passphrase](#4-locking-a-key-with-a-passphrase) |
| Hide how big a file is, or that a file exists at all | [5. Hiding a file's size](#5-hiding-a-files-size) |
| Check your archives are still whole | [6. Checking an archive](#6-checking-an-archive) |
| Clean up after a crash | [7. After a crash or power cut](#7-after-a-crash-or-power-cut) |
| Swap keys with people you can meet | [8. Preparing drives](#8-preparing-drives), [9. The meeting](#9-the-meeting), [10. At home after the meeting](#10-at-home-after-the-meeting) |
| Prove a file came from one person | [11. Seals, for two people](#11-seals-for-two-people), [12. Signatures, for a group](#12-signatures-for-a-group) |
| Send secret messages to people you met | [13. Messages](#13-messages) |
| Settle an argument about a signature | [14. A dispute](#14-a-dispute) |
| React to a stolen key drive | [15. The kill card and kill notices](#15-the-kill-card-and-kill-notices) |
| Step away from a group | [16. Leaving a group](#16-leaving-a-group) |
| Renew a group's keys | [17. Meeting again](#17-meeting-again) |
| Send files to someone you can't meet | [18. PNP Remote](#18-pnp-remote-for-people-who-cant-meet) |
| Let strangers send you files without saying who they are | [19. A drop for strangers](#19-a-drop-for-strangers) |

Two kinds of security appear below, and pnp always says which one you're getting:

- **Information-theoretic**: secure however much computing power an attacker has, even if P = NP. This covers
  stories 1, 3, 5 and 9 to 17. It holds as long as its assumptions hold: the key is truly random, used once, and
  kept secret, and the computer doing the work is trustworthy ([threat-model.md](threat-model.md)).
- **Computational**: secure only while certain problems stay hard to solve. Stories 4, 18 and 19 are
  computational, and pnp labels them that way every time.

---

## Part 1: your own files

### 1. Encrypting a file

> **Maya** is a freelance accountant. Clients' tax records sit on her laptop, and the laptop goes everywhere with
> her: cafés, trains, client offices. If it's stolen, the records must stay unreadable, now and in twenty years.

Maya encrypts each record with a one-time pad. The ciphertext (`.pnp`) can stay on the laptop; the key goes
straight onto her **code cylinder**, an encrypted external hard disk she carries on her, and never touches the
laptop's own disk:

```
pnp --key-out /media/maya/KEYS client-2026.xlsx
```

pnp never deletes the original. Maya deletes it herself once she has checked the new file (story 6), knowing that
on an SSD a deleted file may stay recoverable: a file that must never be readable from the laptop is best kept
off its disk from the start (on the cylinder, or another drive she controls).

To work on a file, she plugs in the cylinder and decrypts:

```
pnp -d -k /media/maya/KEYS/client-2026.xlsx.pnp.key client-2026.xlsx.pnp
```

**Why it works:** the key is as long as the file, read from the laptop's hardware random sources, and used only
for this file. Without it, the ciphertext gives away nothing but its size bucket, whatever computer a thief
uses. A stolen laptop holds only ciphertexts; the keys are in her pocket.

**What she has to get right:** the cylinder. Whoever has a key and its ciphertext can read the file, and losing
the key loses the file. So she keeps a backup cylinder at home ([code-cylinder.md](code-cylinder.md)).

pnp refuses to encrypt if no hardware random source works (`pnp --sources` shows them), and warns in a virtual
machine, whose host controls both the "hardware" randomness and the memory.

### 2. The interactive mode

> **Maya's business partner, Tom**, doesn't like typing commands.

Tom types `pnp` on its own in the folder with his files. pnp opens a file browser: he ticks files with Space and
presses Enter. Before writing anything, pnp shows exactly what it will write and where each key goes (the code
cylinder, found by its `KEYS` label). Enter on a `.pnp` file shows which key, on which drive, it will be decrypted
with.

**Why it's safe to use instead of the command line:** it runs the same encryption and decryption code, with the
same checks. It also remembers the drives it wrote keys to, and warns in red if a different drive turns up with
the same name, such as someone's stick labelled `KEYS`.

Everything below can be done from the interactive mode too: `s` seals, signs or sends, `p` opens groups and
meetings, `R` opens PNP Remote.

### 3. Splitting a key into shares

> **Jonas** keeps the family's wills and deeds encrypted. A burglar who takes the drive from his desk shouldn't
> get anything, and neither should anyone who opens the bank deposit box.

Jonas splits each key into two **shares**: one on the drive at home, one on a stick in the deposit box.

```
pnp --shares 2 --key-out /media/jonas/HOME --key-out /media/jonas/BANK deeds.pdf
pnp -d -k /media/jonas/HOME/deeds.pdf.pnp.key.1 -k /media/jonas/BANK/deeds.pdf.pnp.key.2 deeds.pdf.pnp
```

**Why it works:** each share alone is pure random noise; only all of them together give the key. That holds
however much computing power is used, as long as the shares are truly random. A thief would have to rob both
places.

**The price:** losing either share loses the file, so Jonas backs up each share as he would a whole key. Up to 16
shares are possible: every one of them is needed.

### 4. Locking a key with a passphrase

> **Priya** travels for work with her key drive. She can't rule out a hotel-room thief copying it while she's at
> dinner.

Priya adds a passphrase to each key, generated by pnp so it's strong:

```
pnp --gen-passphrase                 # 7 random words, about 90 bits
pnp --protect --key-out /media/priya/KEYS contract.pdf
```

**Why it helps:** every passphrase guess costs about a gigabyte of memory and seconds of computing, so a thief with
a copy of the drive can't practically try passphrases by the million.

**Why it's computational only:** it uses ordinary ciphers (Balloon, Argon2id, ChaCha20). It stops common criminals,
not a state with a practical P = NP algorithm, which could search the cipher key directly. It never replaces
keeping the key safe, and it never weakens the pad underneath: break it and you're left with the plain key, exactly
as without `--protect`. Against a state, shares (story 3) and custody are what count.

### 5. Hiding a file's size

> **Lena** is a journalist. She stores interview recordings and a few one-page notes. A ciphertext the exact length
> of a one-page note would say "this is a short document".

By default, pnp already puts every file into a **container** of random-looking bytes whose size is a power of two
(at least 1 MiB), at a random place inside it. So a 3 KB note and a 900 KB note both become 1 MiB containers. Lena
goes further for her most sensitive folder, using one size and a padded key for everything:

```
pnp --size 64M --key-form padded --key-out /media/lena/KEYS note.txt
```

**Why it works:** the container shows only its size bucket. `--size` gives every file the same bucket, and
`--key-form padded` makes the key as long as the container, so the key's size gives nothing away either. Only the
number of files, and when they're written, still show.

`--format 2` writes the older format (exactly as long as the file plus 40 bytes) for comparison or for tools
that expect it; it doesn't hide the length.

Lena also crosses borders, where she could be made to hand over "the key". So her source's notes go into the same
container as an ordinary recording, with their own key on a second drive she keeps elsewhere. If she's pressed
further, she can make a decoy key, at any time and from the container alone, that opens the notes' region to a
harmless file:

```
pnp interview.wav --hide source-notes.txt --hidden-key-out /media/lena/SECRET/notes.key
pnp --decoy grocery-list.txt --at OFFSET --check-against interview.wav.pnp.key --key-out decoy.key interview.wav.pnp
```

**Why it works:** every key opens one range of the container and says nothing about the rest, and a decoy key is
distributed exactly like a real one. Nobody can prove from the bytes that another key exists, though they can
still disbelieve her: deniability, not immunity. The rules (never reveal two keys that overlap, never keep a decoy
with the real key of its bytes) are in [hidden.md](hidden.md).

### 6. Checking an archive

> **The Okafor family archive** holds thirty years of encrypted photos on hard disks and their keys on others. Disks
> fail quietly.

Once a year, they check every file against its key, without decrypting anything to disk:

```
pnp --verify -k /media/okafor/KEYS/1998-wedding.zip.pnp.key 1998-wedding.zip.pnp && echo whole
```

**Why it works:** every pnp file carries a one-time MAC, an integrity check that catches even one changed bit with
overwhelming probability (a forger's chance is at most about 2^-90 for a 1 TiB file), whatever their computing
power. `--verify` runs that check over every byte and writes nothing. A failure means it's time to use the backup
copy.

### 7. After a crash or power cut

> **Maya's** laptop battery died halfway through encrypting a large file.

The next time pnp writes into or reads from that folder, it lists what the interrupted run left behind: hidden
`.pnp-part` files (unfinished outputs) and, if she had used `-f`, hidden `.pnp-old` files (old versions moved aside).
She deletes the parts and encrypts again. Her original file was never touched.

**Why nothing should be lost:** pnp writes each output under a hidden name, syncs it to disk and only then renames it into
place, and saves the key before the ciphertext. So a `.pnp` file under its real name always has its whole key. pnp
is tested by killing it at every step of saving; surviving a real power cut is the same design, but not yet tested
with a simulated one ([recovery.md](recovery.md)).

---

## Part 2: people who meet

Encrypting your own files needs nobody else. Talking to other people securely, even if P = NP, needs key material
they got from you **by hand**. A pnp **meeting** swaps it in one sitting, and afterwards the people who were there
can seal, sign and message each other for months.

Our example group: **Ana, Ben, Chloe and Dev**, who run a small investigative cooperative. Ana and Ben also work
as a pair on a separate case.

### 8. Preparing drives

> A week before the meeting, each of them prepares two external drives.

Each person needs a **courier** drive (it travels between laptops at the meeting) and a **self** drive (it
carries their own share home). Spinning hard disks are preferred: they really overwrite in place, unlike flash.
Optionally a third, small drive becomes a **kill card** (story 15).

```
sudo pnp-courier-setup /dev/sdX      # erases the drive: one partition of pnp's own type, no filesystem
pnp --courier-check /dev/sdX1        # writes the whole drive and reads it back
```

**Why:** the drives have no filesystem, so no laptop ever mounts or parses something another laptop wrote. The
full write and read-back catches a fake-capacity drive before the meeting, not during it. Each drive needs this
once, not before every meeting.

**Nobody brings a code cylinder to the meeting.** Cylinders only ever go into their owners' own machines.

### 9. The meeting

> Saturday afternoon, around Chloe's kitchen table. Four laptops, eight drives, no network needed.

Everyone starts the wizard on their own laptop (`pnp`, then `p`, or directly):

```
pnp --meet --self /dev/sdX1 --courier /dev/sdY1
```

1. **The roster.** Chloe creates the group and answers the wizard's questions: four people, named (not anonymous),
   the names, monthly key sets for six months, how much each person expects to sign and send per month (the
   wizard shows how much storage that needs), one cheater tolerated, kill threshold 2. The others choose "join"
   and type their number on the list. Chloe's laptop writes the roster onto each courier, and every screen shows a
   **check code**. They read them aloud: all four match, so everyone has the same roster.
2. **Two rounds of courier swaps.** The wizard says whose courier to hand on and whose comes back. Each laptop
   writes onto the courier it receives, which goes straight back to its owner. When your own courier returns, your
   laptop moves its contents to your self drive, overwrites the courier and reads it back. A courier addressed to
   someone else is refused.
3. **The check.** Each laptop verifies a test signature and a test seal from every other member, in memory, and
   shows a tick for each. Four ticks on every screen and they're done.

**Why it works:** the key material is made from each laptop's hardware randomness and swapped by hand, so nothing
rests on a hard problem. Pools are the XOR of both sides' bytes, so neither laptop alone controls them. Nothing
secret is shown on screen: what matters is who handles which drive, and a courier only ever passes between its
owner and the member it's addressed to.

### 10. At home after the meeting

> That evening, alone, Dev imports his share.

```
pnp --import /dev/sdX1 /media/dev/CYLINDER --kill-card /dev/sdZ1
```

pnp makes the group's folder on Dev's cylinder, checks every test from the meeting again, and writes his kill card.
He then overwrites the self drive and courier, or keeps them with his vault.

Dev keeps **several cylinders by trust level**: a daily one with the current month, a vault at home with the later
months and the kill card, and a separate one for the cooperative so that losing his daily cylinder never exposes
it.

```
pnp --move <KEYSET-ID> --to /media/dev/VAULT     # pnp --info lists the key sets and where each one is
```

**One rule that's different from ordinary keys:** never back up or restore a group folder. Its keys are used up as
they go, and a restored copy would bring used ones back. Using one twice breaks the guarantee.

### 11. Seals, for two people

> Ana sends Ben a draft contract for their joint case, by email. Ben wants to know it's really from Ana and
> unchanged, but Ana doesn't want to hand Ben a proof he could show a court.

```
pnp --seal draft.pdf --to ben        # Ana: draft.pdf.pnp.seal, 40 bytes, sent alongside
pnp --check-seal draft.pdf           # Ben: "Sealed by ana. Only you and ana could have made this ..."
```

**Why it works:** a seal is a one-time MAC with a key only Ana and Ben share. Anyone else's forgery succeeds with
probability at most about 2^-90 per attempt for a 1 TiB file, whatever their computing power. **Why it's
deniable:** Ben could have made the same seal himself, so it convinces Ben and nobody else. Each seal is checked
once; a replayed one is refused.

### 12. Signatures, for a group

> Chloe circulates the cooperative's budget. Everyone must be able to check it's hers, and she mustn't be able to
> claim later that she never approved it.

```
pnp --sign budget.ods                # Chloe: budget.ods.pnp.sig
pnp --verify-sig budget.ods          # anyone else: "Signed by chloe, accepted at level 1."
```

**Why it works:** at the meeting, each member received a secret, shuffled part of Chloe's signing functions.
Chloe can't know who holds which, so she can't aim a signature at one member to be accepted and at another to be
rejected, and outsiders hold nothing to forge with. Forging, denying and splitting the group each succeed with
probability at most 2^-64,
as long as no more members cheat than the group tolerates (one, here) and the couriers' custody was kept.

**Limits:** only the four can check it; it isn't a public signature. Each signature uses up a slot, and signing
takes time in proportion to the file's size: fine for documents, slow for multi-gigabyte files. pnp reports a
signature that isn't exact ("someone tampered with it") even when it's still accepted at a lower level: raise it
with the group.

### 13. Messages

> Ben has a source's documents to pass to Dev, and a summary for everyone.

```
pnp --send documents.zip --to dev --sign     # documents.zip.pnp
pnp --send summary.txt --to all              # one per member: summary.txt.N.pnp, N their number
pnp --receive documents.zip.pnp              # Dev: documents.zip, and documents.zip.pnp-signed
```

The `.pnp` files can travel any way at all: email, a shared folder, a stick in the post. With `--pad`, a message
is padded to the next power of two (at least 4 KiB), so its size doesn't say how long the summary is; that uses up
pool pad like content does, so it's a choice per message.

**Why it works:** each message is encrypted with a one-time pad from the pool Ben and Dev share, with a MAC, so
it's secret and tamper-evident whatever the attacker's computing power. Its header is a one-time random locator
that names no group, member or key set. The pad is wiped as it's used, so a cylinder stolen later can't read old
messages. Messages that arrive out of order are found (up to 16 ahead; `--lookahead N` looks further).

Because Ben signed it, Dev also keeps `documents.zip.pnp-signed`, which he can show to Ana or Chloe as proof that
Ben sent it (`pnp --verify-sig documents.zip.pnp-signed`). It names who it was originally sent to, so it can't be
passed off as sent to someone else.

### 14. A dispute

> Months later, Ben says a signed instruction from Ana looks wrong. Ana says she signed it.

Each member checks the signature at the dispute level and says whether they accept it:

```
pnp --verify-sig instruction.pdf --level -1
```

**Why it settles it:** the signature is valid if more than half the members accept it at that level. With at most
one cheater, a cheating signer can't make honest members disagree, and a cheating member can't make a valid
signature fail, except with probability at most 2^-64.

### 15. The kill card and kill notices

> Dev's bag is stolen on the train, with his daily cylinder inside. It's encrypted with LUKS, but he must assume
> whoever has it will eventually get at the keys.

**What's at risk:** with Dev's keys, a thief could sign as Dev, read messages to Dev, and seal things to the others
in his name. The group must stop trusting those keys. That's what a **kill notice** does.

Dev has no cylinder, so he uses his **kill card**, the small drive from story 10 that he kept in his vault at home.
It holds half of his emergency keys (the cylinder held the other half, so no key is ever used twice), which is
enough to sign a notice without the cylinder:

```
pnp --kill member:dev --reason compromised --since 2026-11-20 --kill-card /dev/sdZ1
```

This writes `kill-<number>.pnp-kill`. Dev gives the file to Ana (any way at all: it carries signatures, not
secrets). Ana adds hers:

```
pnp --kill-sign kill-1234.pnp-kill
```

**Why two people:** the group's **kill threshold** is 2. One signature only **warns**: everyone's pnp shows the
notice, and sending with the reported keys asks for `--despite-warning`. That way a single member, or a thief holding someone's
emergency keys, can't shut the group down alone. At two signatures the notice **kills, for good**: Dev's keys stop
working for everyone, and their unused parts are wiped.

**How it spreads:** pnp looks for notices in the group's `kills/` folder and the current folder before every action,
and carries them inside every message. So once Ana sends anything to Chloe, Chloe's pnp learns of the kill too.

**Other scopes:** `--kill group` ends the whole group (for example, if the cooperative is compromised), `--kill
sets:ID,...` only certain key sets (say, the month that was on the stolen cylinder). `--reason ended` marks keys
retired rather than compromised, and `--since` records from when the keys may have been exposed. In a pair, either
person can kill alone.

**What a kill can't do:** it can't take back what others already received. Dev's next step is a re-meeting (story
17).

Without a kill card, Dev would ask two other members to make and sign the notice for him.

### 16. Leaving a group

> Chloe takes a new job and steps away from the cooperative.

```
pnp --leave --group cooperative
```

**What it does:** it ends Chloe's own signing keys and pools, and only hers, with a notice only she needs to sign.
The others carry on, warned that the group now tolerates fewer cheaters, until they meet again. Chloe keeps her
verify keys (to settle old disputes) unless she adds `--wipe-verify`. In a pair, leaving ends the pair.

### 17. Meeting again

> Spring: the key sets run out next month, Dev's keys were killed, and Chloe has left. Ana, Ben and Dev meet again,
> with a new member, Esi.

Chloe created the group, but she has left. That doesn't matter: whoever takes the creator's role in the wizard
starts the re-meeting from their own copy of the group folder. Ana does:

```
pnp --meet --self /dev/sdX1 --courier /dev/sdY1 --from /media/ana/CYLINDER/pnp-group-<ID>
```

The wizard lists who stays (Chloe is out), asks how many people there are now, and adds Esi after them. The group's
name and whether it's anonymous carry over; the periods and amounts are asked again. Everyone else joins as at a
first meeting.

At home, `pnp --import` writes the new generation to its own folder (`pnp-group-<ID>-g2`) and retires the old one:
it can still receive what's already on its way until its windows close, but never sends again, and its unused
signing keys are wiped at once.

**Why meet again at all:** everything in a group is finite. Every seal, signature and message uses up slots or pad,
and key sets have validity windows, so a stolen key set becomes useless once its window (plus grace days) is over
by the receivers' own clocks. When supplies run low, pnp says "meet again".

pnp has no network, so it can't know the true date. If a laptop's clock goes back before a day pnp has already
seen, pnp stops until you confirm with `--clock-ok`.

---

## Part 3: people who can't meet

### 18. PNP Remote, for people who can't meet

> **Sam** runs a small newsroom. A whistleblower, **Rae**, lives on another continent, and they will never meet.

Everything in Part 2 needs a meeting. Without one, the only option left is cryptography that rests on hard
problems: **computational security**, which pnp keeps in a separate suite with its own files and a warning every
time.

1. **Identities.** Each makes an identity (a signing key pair) and sends the other the public `.pub` file:
   ```
   pnp --remote-identity Sam             # Sam.pnp-id (private) + Sam.pnp-id.pub; prints the fingerprint
   ```
2. **Trust.** Each compares the other's fingerprint over another channel, here a video call where they read its
   40 words aloud, and gives what they heard to pnp, which compares it exactly before asking for `yes`:
   ```
   pnp --trust Rae.pnp-id.pub --expect "the 40 words Rae read out"
   ```
3. **A bundle of single-use keys.** Sam makes keys that only Rae can send to him with, and sends Rae the public
   bundle:
   ```
   pnp --remote-keygen 20 --identity Sam.pnp-id --for Rae.pnp-id.pub    # Sam-for-Rae-XXXX.pnp-bundle (+ .key)
   ```
4. **Sending.** Rae encrypts and signs a file with the next unused key:
   ```
   pnp --to Sam-for-Rae-XXXX.pnp-bundle --identity Rae.pnp-id memo.pdf     # memo.pdf.pnp
   ```
5. **Receiving.** Sam decrypts; pnp checks that the package is from Rae and her signature before decrypting
   anything, then destroys that key:
   ```
   pnp -d memo.pdf.pnp                   # finds Sam-for-Rae-XXXX.pnp-bundle.key here, or give it with -k
   ```
6. **A public statement.** Sam signs a short note for his readers, who already trust his identity (he published
   its text with `pnp --export-identity Sam.pnp-id.pub`, and read the fingerprint out on air). The signed message
   goes into the newsroom's post as text; anyone can check it with `pnp --remote-verify -` and a paste:
   ```
   pnp --remote-sign note.txt --text --identity Sam.pnp-id      # note.txt.pnp-rsig.txt
   ```
   In the interactive mode, `R`, **Write a message and sign it**, then `c` copies the signed message.

**Why it's built this way:** each key combines five key encapsulations from unrelated kinds of hard problem
(Classic McEliece, FrodoKEM, ML-KEM, sntrup1277, ECDH P-384), so one mathematical breakthrough isn't enough. Each key
opens one file and is destroyed, so breaking one key opens one file. Every package is signed three times (SLH-DSA,
hash-based; ML-DSA-87, lattice-based; and ECDSA P-384), with the signature sealed inside, so nobody watching can tell the package is Rae's. The aim is to make
each file expensive to recover, not impossible.

**What it can't do:** an adversary may keep a package and decrypt it in the future, if all five schemes fall or
P = NP comes with a practical algorithm. A `.pub` file trusted without comparing its fingerprint lets whoever
swapped it read and forge everything. If Sam and Rae ever do meet, they should switch to Part 2, or at least carry
each other's `.pub` files home on a pad from that meeting ([remote.md](remote.md)). If Sam's identity is an old v1
one (retired in 0.1.1-alpha.13), he makes a new one, and Rae checks its fingerprint again.

### 19. A drop for strangers

> Sam wants tips from people he has never heard of, who won't tell him who they are. **Kit** has documents and
> has never been in touch.

A bundle made for Rae only works because Sam knew Rae first. For strangers, Sam publishes a **drop bundle**: keys
anyone may send with, one key per week.

1. **The drop bundle.** Sam makes a quarter's worth of weekly keys and a signed drop notice naming it, and
   publishes both next to his identity's text and fingerprint (printed under his column too, in hex and in words,
   so a reader can check it against a second source):
   ```
   pnp --remote-drop 13 --identity Sam.pnp-id --start 2026-09-28       # Sam-drop-2026-09-28-XXXX.pnp-drop (+ .key)
   pnp --drop-notice Sam-drop-2026-09-28-XXXX.pnp-drop --identity Sam.pnp-id    # ...pnp-drop.notice
   pnp --fingerprint --card Sam.pnp-id.pub                             # the block for the column
   ```
2. **Trust.** Kit gives pnp the words printed under the column, and pastes Sam's identity text:
   ```
   pnp --trust - --expect "the 40 words from the column"   # paste, pnp compares exactly, type yes
   ```
3. **Sending.** Kit sends with this week's key. pnp first checks the drop notice beside the bundle (that this is
   Sam's current bundle, and this week's key isn't retired), then makes a new identity just for this package and
   signs with it; nothing outside the encryption says who sent it. Kit asks for a way to be answered:
   ```
   pnp --to Sam-drop-2026-09-28-XXXX.pnp-drop --reply 3 files.zip     # files.zip.pnp
   ```
   Kit keeps `files.zip.pnp.sender.pnp-id` (to prove later that the package was theirs) and
   `files.zip.pnp.reply.pnp-bundle.key` (to read Sam's answers), and delivers `files.zip.pnp` however suits them.
4. **Receiving.** Sam decrypts. pnp checks the package, then the signature inside, and tells him it's from an
   identity he doesn't know, with its fingerprint:
   ```
   pnp -d files.zip.pnp                   # files.zip, files.zip.from.pnp-id.pub, files.zip.reply.pnp-bundle
   ```
5. **Answering.** Sam trusts the identity that signed (the fingerprint pnp showed is all there is to go on) and
   answers with the reply bundle Kit sent:
   ```
   pnp --trust files.zip.from.pnp-id.pub
   pnp --to files.zip.reply.pnp-bundle --identity Sam.pnp-id questions.txt
   ```
6. **If the drop is compromised.** Sam destroys its keys at once and publishes a new drop notice, which lists them
   as retired (and a new drop bundle). pnp then refuses to send with a retired key:
   ```
   pnp --retire-drop Sam-drop-2026-09-28-XXXX.pnp-drop.key
   pnp --drop-notice Sam-drop-2026-09-28-XXXX.pnp-drop --identity Sam.pnp-id -f
   ```
   In the interactive mode, `R` has **Make a drop bundle**, **Retire drop keys early** and **Make a drop
   notice**. [An example drop page](https://pnp.regulusarms.com/drop-example.html) shows all of it.

**Why it's built this way:** strangers can't share out single-use keys among themselves without clashing, so each
week has one key that every sender uses (the KEMs are designed for many messages to one key). Each key's
private half is destroyed a week after its own week ends, so what one stolen key opens is about two weeks of tips.

**What it can't do:** a drop key gives up forward secrecy for its lifetime: whoever takes Sam's private drop bundle
before a key is destroyed reads everything sent with it that week. Kit's anonymity covers what's in the files pnp
writes. Everything around them (how the package travels, what's in the documents themselves) is outside pnp. And
it's computational, like story 18.

---

## Choosing

- **Can you meet?** Meet, and use a group or pair: messages and signatures stay secure even if P = NP.
- **Only your own files?** Plain pnp with `--key-out` to a cylinder you carry; add shares if one place isn't safe
  enough, and `--protect` as a second lock against ordinary thieves.
- **Can't meet, and must send anyway?** PNP Remote, knowing it's computational: it buys cost, not certainty.

Whatever you use, the keys are the secret. How you keep them, on drives in your own custody, decides how safe
everything else is ([code-cylinder.md](code-cylinder.md)).
