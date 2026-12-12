"""Optional anchoring of the evidence-ledger head hash on a blockchain TEST network (see contracts/EvidenceRegistry.sol).

Enabled only when CHAIN_RPC_URL, CHAIN_CONTRACT_ADDRESS and CHAIN_PRIVATE_KEY are set and `web3` is installed.
Otherwise the local hash-chained ledger is used on its own and the status is reported honestly as 'not_configured'.
"""
import asyncio
from ..config import settings
from .net import now_iso

ABI = [{"inputs": [{"internalType": "string", "name": "caseId", "type": "string"}, {"internalType": "bytes32", "name": "evidenceHash", "type": "bytes32"}], "name": "anchor", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
       {"inputs": [{"internalType": "string", "name": "caseId", "type": "string"}], "name": "latest", "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}, {"internalType": "uint256", "name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}]


def _anchor_sync(case_id: str, head_hash: str) -> dict:
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider(settings.chain_rpc, request_kwargs={"timeout": 15}))
    acct = w3.eth.account.from_key(settings.chain_private_key)
    c = w3.eth.contract(address=Web3.to_checksum_address(settings.chain_contract), abi=ABI)
    tx = c.functions.anchor(case_id, bytes.fromhex(head_hash)).build_transaction({"from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address), "chainId": w3.eth.chain_id})
    tx.setdefault("gas", w3.eth.estimate_gas(tx))
    tx["gasPrice"] = w3.eth.gas_price
    h = w3.eth.send_raw_transaction(w3.eth.account.sign_transaction(tx, settings.chain_private_key).raw_transaction)
    return {"status": "anchored", "tx_hash": h.hex(), "network": f"chain-id-{w3.eth.chain_id} (test network)", "contract": settings.chain_contract, "anchored_hash": head_hash, "anchored_at": now_iso()}


async def anchor(case_id: str, head_hash: str) -> dict:
    if not (settings.chain_rpc and settings.chain_contract and settings.chain_private_key):
        return {"status": "not_configured", "message": "Blockchain anchoring is not configured; local hash-chained ledger only."}
    try:
        return await asyncio.to_thread(_anchor_sync, case_id, head_hash)
    except ImportError:
        return {"status": "unavailable", "message": "web3 package is not installed."}
    except Exception as e:
        return {"status": "error", "message": f"Anchoring failed ({type(e).__name__})."}
