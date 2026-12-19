# Blockchain-Based Exam Paper Leakage Prevention System

Flask + Web3.py + Solidity (Ganache) + AES-256-GCM + SHA-256 + SQLite + Bootstrap 5.

## Setup
1. Install **Ganache** (GUI on port 7545, or `npx ganache -p 7545`) and start a workspace with >= 3 accounts.
2. `python -m venv venv && source venv/bin/activate` (Windows: `venv\Scripts\activate`)
3. `pip install -r requirements.txt`
4. If your Ganache RPC is not `http://127.0.0.1:7545`: `export GANACHE_URL=http://127.0.0.1:8545`
5. `python app.py` -> open http://127.0.0.1:5000
   (first run downloads solc 0.8.19, compiles and deploys the contract automatically -> `build/contract.json`)

Default admin: **admin / Admin@123** (change it). Optional: `RELEASE_OFFSET_MIN=30` releases papers 30 min before exam time.

## Demo flow
1. Admin: Users -> add a Subject Expert and an Exam Controller (expert gets a Ganache account). Exams -> schedule an exam **3-5 minutes ahead**.
2. Expert: Upload Paper -> choose exam + PDF. Paper is hashed, encrypted, stored in `secure_storage/`, hash+metadata sent to the contract.
3. Controller: open the paper -> **locked with countdown**; early download attempts are blocked and logged.
4. After release time: Verify Integrity, Decrypt & Download.
5. Admin: Blockchain page re-verifies the on-chain hash chain; Audit Logs show every action.
6. Tamper demo: edit a `.enc` file, or restart Ganache -> access is refused / verification fails.

## Architecture / security
| Concern | Implementation |
|---|---|
| Encryption | AES-256-GCM, random 256-bit key + 96-bit nonce per paper, paper ID as AAD |
| Key storage | Per-paper key wrapped with server master key (`.master_key`, outside DB/chain); never on blockchain |
| Hashing | SHA-256 of original PDF stored on-chain; re-checked after decrypt |
| Smart contract | `contracts/ExamPaperRegistry.sol`: append-only, no update/delete; each record stores `prevHash` and `recordHash = keccak256(prevHash, paperId, fileHash, releaseTime, timestamp)` |
| Time lock | Server compares **on-chain** `releaseTime` to current time before releasing the key; DB/chain mismatch blocks access |
| Auth | Werkzeug password hashing, sessions (30 min), role checks, CSRF tokens, 5-failure lockout, audit log |
| Upload checks | `.pdf` extension, `%PDF-` magic bytes, 10 MB limit, release time must be in future |

## Limitations (mention in viva)
- Ganache is a local single-node chain; production would use a permissioned network (Hyperledger Besu/Quorum) or a testnet.
- Time-lock is enforced by the application server (the key is held server-side). For stronger guarantees use threshold/KMS key release or time-lock encryption.
- Whoever controls the server and `.master_key` is trusted; use HSM/KMS in production. Run behind HTTPS.
