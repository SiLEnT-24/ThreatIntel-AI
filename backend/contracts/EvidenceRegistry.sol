// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title EvidenceRegistry
/// @notice Stores tamper-proof timestamps of ThreatIntel AI evidence-ledger head hashes (deploy on a TEST network, e.g. Sepolia / Ganache).
contract EvidenceRegistry {
    struct Record { bytes32 evidenceHash; uint256 timestamp; address submitter; }

    address public owner;
    mapping(string => Record[]) private records;   // caseId => append-only history

    event EvidenceAnchored(string indexed caseId, bytes32 evidenceHash, uint256 timestamp, address submitter);

    constructor() { owner = msg.sender; }

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function anchor(string calldata caseId, bytes32 evidenceHash) external onlyOwner {
        records[caseId].push(Record(evidenceHash, block.timestamp, msg.sender));
        emit EvidenceAnchored(caseId, evidenceHash, block.timestamp, msg.sender);
    }

    function latest(string calldata caseId) external view returns (bytes32, uint256) {
        uint256 n = records[caseId].length;
        require(n > 0, "no record");
        Record storage r = records[caseId][n - 1];
        return (r.evidenceHash, r.timestamp);
    }

    function count(string calldata caseId) external view returns (uint256) { return records[caseId].length; }
}
