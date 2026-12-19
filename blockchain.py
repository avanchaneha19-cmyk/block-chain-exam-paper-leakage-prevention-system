"""Web3.py integration with Ganache + auto compile/deploy of the Solidity contract."""
import json, os
from web3 import Web3

BASE = os.path.dirname(os.path.abspath(__file__))
SOL = os.path.join(BASE, "contracts", "ExamPaperRegistry.sol")
META = os.path.join(BASE, "build", "contract.json")
GANACHE_URL = os.environ.get("GANACHE_URL", "http://127.0.0.1:7545")  # GUI=7545, CLI=8545
SOLC_VERSION = "0.8.19"

w3 = Web3(Web3.HTTPProvider(GANACHE_URL, request_kwargs={"timeout": 30}))
_contract = None


def connected() -> bool:
    try:
        return w3.is_connected()
    except Exception:
        return False


def _compile():
    from solcx import compile_files, install_solc
    install_solc(SOLC_VERSION)
    out = compile_files([SOL], output_values=["abi", "bin"], solc_version=SOLC_VERSION)
    key = [k for k in out if k.endswith(":ExamPaperRegistry")][0]
    return out[key]["abi"], out[key]["bin"]


def get_contract():
    """Return contract; (re)deploys automatically if Ganache was reset."""
    global _contract
    if _contract is not None:
        return _contract
    meta = json.load(open(META)) if os.path.exists(META) else None
    if meta and len(w3.eth.get_code(Web3.to_checksum_address(meta["address"]))) > 0:
        _contract = w3.eth.contract(address=Web3.to_checksum_address(meta["address"]), abi=meta["abi"])
        return _contract
    abi, bytecode = _compile()
    tx = w3.eth.contract(abi=abi, bytecode=bytecode).constructor().transact({"from": w3.eth.accounts[0]})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    meta = {"address": receipt.contractAddress, "abi": abi, "deploy_tx": Web3.to_hex(tx)}
    os.makedirs(os.path.dirname(META), exist_ok=True)
    json.dump(meta, open(META, "w"), indent=2)
    _contract = w3.eth.contract(address=receipt.contractAddress, abi=abi)
    return _contract


def contract_info():
    c = get_contract()
    meta = json.load(open(META))
    return {"address": c.address, "deploy_tx": meta.get("deploy_tx"), "url": GANACHE_URL,
            "accounts": w3.eth.accounts, "block": w3.eth.block_number}


def store_paper(sender, paper_id, file_hash_hex, exam_name, code, semester, release_ts):
    c = get_contract()
    tx = c.functions.storePaper(paper_id, bytes.fromhex(file_hash_hex), exam_name, code,
                                semester, int(release_ts)).transact({"from": sender})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    if receipt.status != 1:
        raise RuntimeError("Transaction reverted")
    return Web3.to_hex(tx), receipt.blockNumber


def get_record(paper_id):
    t = get_contract().functions.getPaper(paper_id).call()
    if t[7] == 0:
        return None
    return {"paper_id": t[0], "file_hash": t[1].hex().removeprefix("0x"), "exam_name": t[2],
            "subject_code": t[3], "semester": t[4], "release_time": t[5], "uploader": t[6],
            "timestamp": t[7], "prev_hash": t[8].hex().removeprefix("0x"),
            "record_hash": t[9].hex().removeprefix("0x")}


def verify_registry():
    """Walk the whole on-chain hash chain and recompute every record hash."""
    c = get_contract()
    prev = "00" * 32
    rows = []
    for i in range(c.functions.count().call()):
        rec = get_record(c.functions.ids(i).call())
        calc = Web3.solidity_keccak(
            ["bytes32", "string", "bytes32", "uint256", "uint256"],
            [bytes.fromhex(rec["prev_hash"]), rec["paper_id"], bytes.fromhex(rec["file_hash"]),
             rec["release_time"], rec["timestamp"]]).hex().removeprefix("0x")
        rec["index"] = i
        rec["link_ok"] = rec["prev_hash"] == prev
        rec["hash_ok"] = calc == rec["record_hash"]
        rec["valid"] = rec["link_ok"] and rec["hash_ok"]
        prev = rec["record_hash"]
        rows.append(rec)
    return rows


def recent_blocks(n=12):
    latest = w3.eth.block_number
    out = []
    for i in range(latest, max(-1, latest - n), -1):
        b = w3.eth.get_block(i, full_transactions=True)
        parent_ok = True if i == 0 else b.parentHash == w3.eth.get_block(i - 1).hash
        out.append({"number": b.number, "hash": Web3.to_hex(b.hash), "parent": Web3.to_hex(b.parentHash),
                    "time": b.timestamp, "parent_ok": parent_ok,
                    "txs": [{"hash": Web3.to_hex(t["hash"]), "from": t["from"], "to": t["to"]} for t in b.transactions]})
    return out
