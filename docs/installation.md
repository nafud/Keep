# Installation

## Download { #release }

```bash
wget https://github.com/nafud/Keep/releases/download/v2.1/keep-x86-64
wget https://github.com/nafud/Keep/releases/download/v2.1/keep-x86-64.sha256
sha256sum -c keep-x86-64.sha256
mv keep-x86-64 keep
chmod +x keep
```

`sha256sum` must answer `keep-x86-64: OK`. The checked file is then named `keep`, which is what these pages call the program. This is the file for x86-64. For an arm64 machine, fetch `keep-arm64` and `keep-arm64.sha256` from the same place and go on in the same way. The SHA-256 of both files in [release 2.1](https://github.com/nafud/Keep/releases/tag/v2.1) is shown below.

```text
86dcdd672fb0a231dbcf386c5151cf1217de0602add7a2c4c020889d9161344a  keep-x86-64
dafac5df1adf880a6126285292b45d0876d1f0e2e862261236d15c6e7f124c3f  keep-arm64
```

The checksum file comes from the same place as the binary, so it only shows that the download is complete. To rely on the source alone, build the file yourself.

## Or build it { #build }

```bash
sudo apt install git make musl-tools
git clone --branch v2.1 https://github.com/nafud/Keep.git
cd Keep
make
./keep -V
```

```text
keep 2.1 (2026-12)
```

On Ubuntu 24.04 with gcc 13.3.0 and musl 1.2.4, the build produces the released file byte for byte, on x86-64 and on arm64. Other toolchains were not compared. The checks of the program are run by `tests/unit-check.sh`, which needs Python 3 and `cryptsetup` and ends with `RESULT: PASS`.

## On scene { #scene }

Copy `keep` to your own medium and note its SHA-256 for the examination record.

```bash
sha256sum keep
```

On the examined system, mount the medium without `noexec` and start the file as root.

```bash
sudo /media/tools/keep -d /media/evidence
```

Keep needs Linux on x86-64 or arm64 and root, and nothing else. [Usage](usage.md#capabilities) describes how a medium is prepared for a run without `sudo`, and [About](about.md#tested) lists the systems it was tested on.

Keep writes only into the destination, which is the directory given with `-d` or otherwise the current directory. The examiner chooses that place and Keep does not test it, so four points are worth weighing beforehand.

- **Room.** Each LUKS2 header backup takes about 16 MiB, and a memory image takes as much room as the machine has memory.
- **The system's own storage.** A file written there changes that storage.
- **An encrypted volume of the system.** A key written into it is locked in with the data at power-off.
- **FAT and exFAT.** These keep no file permissions, so only the medium itself protects the key files. FAT32 also holds no file of 4 GiB or more, so a memory image of that size fails there.
