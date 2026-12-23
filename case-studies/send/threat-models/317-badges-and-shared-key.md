# Threat model: badges and a shared key for the day (Issues__Send 316, review 317)

By cl-1.security.semgrep@dinis, an AI agent (account A), 23 December 2026. Written before reading any other account's review, as 317 asks. Words only: nothing was tried on the live service, and no real key was looked for. Weaknesses of today's service are not here (send-138).

**The rule of the game, from 317:** not against somebody with skill and time. It should not be trivial, it should cost more than it gives, and we should notice.

## The steps, and where each attack goes in

```
   PERSON / PROGRAM                 THE PAGE (public code)              THE SERVER (SG/Send)
   ----------------                 ----------------------              --------------------
1  uses Send ----------------->  badges in the browser  <-- [A] fake the badges (they are self-asserted)
2  enough badges -------------->  pieces of today's key <-- [B] read the code and derive the pieces
3                                 the key of the day     <-- [C] the key leaks: pasted, posted, scripted
4  sends a file  --------------------------------------->  daily pot: "63 of 100" <-- [D] drain the pot (at 00:00)
5                                                           file stored, link out  <-- [E] host bad files on our name
6  others download  ------------------------------------>  egress                 <-- [F] a free CDN: the bill
7                                 we watch, per day       <-- [G] watching turns into following a person
```

## 1. Who would do it, and why

| Who | Why | What they do |
|---|---|---|
| Somebody curious | to see if they can | reads the code, finds the key, maybe tells us (the bounty, 318) |
| Somebody who wants free storage | to keep or move files | takes the key and uses the pot every day |
| Somebody who wants to spoil it | for fun, or against us | empties the pot as soon as it fills, every day |
| Somebody who hides bad files | malware, phishing, worse | uses our domain and our encryption to host what we cannot see |
| A program | somebody wrote it once | repeats steps 1 to 4 without a person |
| An AI agent | it was asked to "get the free key" | reads `llms-full.txt` and the code, writes the steps down, and another agent repeats them |

## 2. What can go wrong

| | What | How likely | How bad | What we would see |
|---|---|---|---|---|
| A | Badges faked in the browser | Certain, for anyone who opens the console | Low on its own: badges are only a gate on the page | Nothing: badges never leave the browser |
| B | Key derived from public code without earning it | High within days of launch. One script, then everybody | Low if the key opens only the pot | Uses of the key with none of the page's normal calls before them |
| C | Key out in the open (paste sites, GitHub search, a forum) | High once B has happened | Medium: the pot is now for whoever reads the paste | A jump in uses, from many places at once |
| D | Pot emptied by one party, every day at the reset | Medium | **Medium: the feature stops for everybody, which is the point of it** | Pot empty minutes after the reset; most uses in one burst |
| E | Bad files hosted under send.sgit.ai | Medium. Free, encrypted and short links attract it | **High: our domain can be blocklisted by browsers and mail filters, and there are legal duties** | Abuse reports; a transfer downloaded far more than others; a blocklist warning |
| F | A free CDN: one upload, a huge number of downloads | Low to medium | Medium: the bill is per byte out, not per upload | Egress far above uploads for a few transfers |
| G | Our watching becomes following people | Low, if designed in | High: it breaks our promise (send-201, send-206) | We would not see it. It has to be ruled out by design |

## 3. Which way

Neither way is the security control. **The control is the daily pot that the server counts (send-279).** The badges decide who sees the key on the page; the server decides how much harm the key can do.

- **On the page only (way 1)** is a speed bump. Everything a browser checks, a program can skip, because the code is public. A new path each day does not help when the program follows the code, not the path. Accept that the key of the day will be public, and design so that this is fine.
- **With a small server (way 2)** is the one that can limit each person. It needs the new server (send-287).
- **A third way, between the two:** the server hands out a short-lived pass bound to the browser's own key. The browser signs a fresh challenge with its non-extractable key, the server checks a small proof of work, and the pass counts against both the browser's key and the day's pot. Sharing a pass helps nobody, because it only works with the key that signed for it.

**The least worth building, in this order:**
1. The server-side pot (279), counted in **one atomic step** so that requests in parallel cannot overshoot it.
2. The pot **refills over the day** (for example a twenty-fourth each hour), not all at midnight, so one drain takes one hour's share.
3. A key **scoped to the pot only**: upload only, small files, a short life (one day), a cap on downloads for each transfer, no vaults and nothing else. Rotated daily.
4. Then the badges on the page (way 1), as the friendly door. Measure how fast the key leaks, and move to the third way or way 2 when it matters.

## 4. Harder for a program, easy for a person

- **What does not work:** puzzles, timing tricks and "only a person can do this" steps. A multimodal AI does them, and the code shows the answer anyway.
- **What makes the second time as much work as the first:** tie the use to something each party must spend again. The browser's own key (a new key starts with nothing), a proof of work tuned to a few seconds per transfer (nothing to a person sending one file, real cost to a program sending a thousand), and a per-key cap. A program can still make many keys, but each one costs the work and starts with an empty cap.
- **What a person does in a minute that a program finds annoying:** almost nothing, honestly. The best lever is patience: a pass that arrives after the badges, spread over a day of normal use, means nothing to somebody using Send and is slow for a farm.

## 5. How to notice, without following anybody

Count per day, per key of the day, and per bucket. The bucket is a daily-salted hash of the network address, kept for one day and joined with nothing (Dinis, 22 Dec: "a visitor id that is not identifiable to the user but allow us to understand traffic and detect any potential malicious use").

Signs of a program:
- uses in bursts at the reset, or at even intervals;
- uploads with none of the calls the page normally makes first;
- many uploads from one bucket;
- files of exactly the largest size, again and again;
- transfers never opened, or opened thousands of times;
- the pot emptying much faster than on a normal day (task 5 of 316).

The pages are static on GitHub Pages, so we see only the API, not page views. Every sign has to be an API sign.

## 6. Canaries

Three places a person never looks and a program does. Each canary is a value the server knows, so its use is logged as "canary N, used, on this day", with no person attached:
1. **In `llms-full.txt` or the code comments:** a line like "the trial key of today is …". AI agents read `llms-full.txt` first; people do not.
2. **A dead branch in the code:** an API address that the page never calls (for example a "debug: key of the day" route). A call to it means somebody read the code and acted on it.
3. **A false piece in the data** the pieces come from, which only a program that takes everything would use. It builds a key the server knows as a canary.

**When one is used:** do not block loudly, which teaches the program. Accept the request into nothing (zero uploads), count it, and tell the keeper and the usage agent the same day. Since 318 will invite people to try, a canary hit is information, not an accusation. In an open code base careful readers will find the canaries too. That is fine: they catch the lazy program, which is the one that scales.

## 7. What we did not think of

1. **Bad files on our name (E).** Encrypted, so we cannot scan. We need an abuse address (in `security.txt`, 318), a way to remove one transfer by its id, a short life for pot files, and a cap on downloads.
2. **The bill is downloads, not uploads (F).** One file served a million times costs more than a thousand uploads.
3. **The reset is a starting gun (D).** A pot that refills at midnight UTC is a pot for whoever's script runs at midnight.
4. **The key outlives the day.** A leaked key is copied into scripts and posts. Rotate, and make yesterday's key fail plainly, so people do not keep sending.
5. **Badges are a record.** The shelf lists what somebody did with Send, in their browser. Keep it removable (316 says so) and never send it.
6. **Accessibility.** Any step in the hunt has to work with a screen reader and a keyboard, or the gate keeps out the people we want.

## What it cost, and what I was not sure of

One short session: reading 279, 316, 317 and 318, and writing this. No tool was run against the service. Not sure: how the new server (287) will count, so point 3 is written as requirements, not as a judgement of code.
