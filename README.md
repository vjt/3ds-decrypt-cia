# 3ds-decrypt-cia

Decrypts a legit (title-key encrypted) Nintendo 3DS CIA so that [Azahar](https://github.com/azahar-emu/azahar)
runs it: Azahar refuses encrypted content, whatever keys it has.

```
3ds-decrypt-cia.py aes_keys.txt game.cia game.cxi   # content 0 only: Azahar boots it directly
3ds-decrypt-cia.py aes_keys.txt game.cia game.cia   # the whole CIA: Azahar installs it (updates, DLC)
```

It decrypts the title key from the ticket (common key, slot 0x3D), each content (AES-CBC), then the NCCH
ExHeader, ExeFS and RomFS (AES-CTR, slots 0x2C / 0x25 / 0x18 / 0x1B); it sets NoCrypto and rewrites the TMD
content hashes. Seed crypto (titles from system 9.6 on) takes the seed from `seeddb.bin` next to `aes_keys.txt`.
Not handled: NCCH with the fixed-key flag.

Needs Python 3 and [`cryptography`](https://pypi.org/project/cryptography/).

**No keys here.** `aes_keys.txt` is in Azahar's format (`name=hex` lines: `generatorConstant`, `slot0xNNKeyX`,
`commonN`), dumped from your own console; Azahar reads the same file and `seeddb.bin` from its `sysdata` directory.

Formats: [3dbrew](https://www.3dbrew.org/) (CIA, Ticket, Title metadata, NCCH, AES key scrambler).
