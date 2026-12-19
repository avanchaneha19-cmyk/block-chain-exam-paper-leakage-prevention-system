// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @title ExamPaperRegistry
/// @notice Append-only registry of encrypted exam paper hashes + metadata.
///         Each record stores the hash of the previous record, forming a hash chain.
///         There is deliberately NO update/delete function -> tamper-evident.
contract ExamPaperRegistry {
    struct Paper {
        string  paperId;
        bytes32 fileHash;     // SHA-256 of the ORIGINAL pdf
        string  examName;
        string  subjectCode;
        string  semester;
        uint256 releaseTime;  // unix time after which the paper may be accessed
        address uploader;
        uint256 timestamp;    // block timestamp of upload
        bytes32 prevHash;     // recordHash of previous paper (0x0 for first)
        bytes32 recordHash;   // keccak256(prevHash, paperId, fileHash, releaseTime, timestamp)
    }

    mapping(bytes32 => Paper) private papers;
    string[] public ids;
    bytes32 public lastRecordHash;
    address public owner;

    event PaperStored(string paperId, bytes32 fileHash, address indexed uploader,
                      uint256 releaseTime, bytes32 recordHash);

    constructor() { owner = msg.sender; }

    function storePaper(
        string memory paperId,
        bytes32 fileHash,
        string memory examName,
        string memory subjectCode,
        string memory semester,
        uint256 releaseTime
    ) public {
        bytes32 key = keccak256(bytes(paperId));
        require(papers[key].timestamp == 0, "Paper already exists");
        require(releaseTime > block.timestamp, "Release time must be in future");

        Paper storage p = papers[key];
        p.paperId = paperId;
        p.fileHash = fileHash;
        p.examName = examName;
        p.subjectCode = subjectCode;
        p.semester = semester;
        p.releaseTime = releaseTime;
        p.uploader = msg.sender;
        p.timestamp = block.timestamp;
        p.prevHash = lastRecordHash;
        p.recordHash = keccak256(abi.encodePacked(lastRecordHash, paperId, fileHash, releaseTime, block.timestamp));

        lastRecordHash = p.recordHash;
        ids.push(paperId);
        emit PaperStored(paperId, fileHash, msg.sender, releaseTime, p.recordHash);
    }

    function getPaper(string memory paperId) public view returns (Paper memory) {
        return papers[keccak256(bytes(paperId))];
    }

    function verifyHash(string memory paperId, bytes32 h) public view returns (bool) {
        Paper storage p = papers[keccak256(bytes(paperId))];
        return p.timestamp != 0 && p.fileHash == h;
    }

    function isReleased(string memory paperId) public view returns (bool) {
        Paper storage p = papers[keccak256(bytes(paperId))];
        require(p.timestamp != 0, "Unknown paper");
        return block.timestamp >= p.releaseTime;
    }

    function count() public view returns (uint256) { return ids.length; }
}
