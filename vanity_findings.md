# Vanity Addresses

Deployer: SafeSummoner (`0x00000000004473e1f31C8266612e7FD5504e6f2a`)

## MultisigFactory

PREFIX: 0x00000000 (4 leading zero bytes)
InitCodeHash: `0x1d7bca92a0184238a3446ae3ccc48abcd4facb2c4c44818a6315d7ca6d973ec5`

| # | Address | Salt | Nonce |
|---|---------|------|-------|
| 1 | `0x000000000e8CB9ed9DC2114d79d9215eacb9cB07` | `0xfad8bc2b4d83ca2891c6ecf1ca89079eadf8f9c7a4fe95dec9a8baaeb9676f9a` | 113461149807562893010865206756202330745324830159879454004595673428689907314586 |

## TimelockExecutor

PREFIX: 0x00000000 (4 leading zero bytes)
InitCodeHash: `0x5a9c4b69380d3d2cc4dc369a04aba7e8c949f9fefcc475b146367005f02f9c88`

| # | Address | Salt | Nonce |
|---|---------|------|-------|
| 1 | `0x00000000a72A30AdBf38e14d36BCE2610ec3973F` | `0x000000000000000000000000000000000000000000000000000000000cb84ef3` | 213405427 |

## PQExecutor (CreateX CREATE3)

Deployer: CreateX (`0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed`), salt sender-bound to
`0x3669Adc6C495400c84f9FB7b152c50ffAD9b346f` (byte 21 = 0x00: same address on every chain,
and only that sender can deploy there). The address does not depend on bytecode.
Mined with `script/create3_mine.c`; verified with CreateX `computeCreate3Address` on
Sepolia and mainnet.

PREFIX: 0x00000000 (4 leading zero bytes)

| # | Address | Salt |
|---|---------|------|
| 1 | `0x00000000b6283E903Fb49E8734609676d494c2cE` | `0x3669adc6c495400c84f9fb7b152c50ffad9b346f00000000000000011efec2ed` |

Use it as `SALT_EXECUTOR` for `script/DeployPQ.s.sol`.
