// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/utils/Address.sol";
using Address for address;

/**
 * @title DON-8: Enhanced Decentralized NGO Donation Platform
 * @dev Supports ETH & ERC20 donations with multisig governance, reentrancy protection, and enhanced security
 */
contract EnhancedDonationPlatform is ReentrancyGuard, Pausable {
    using Address for address;

    // ------------------ CONSTANTS ------------------
    uint256 public constant MAX_SCORE = 1000;
    uint256 public constant SCORE_REWARD = 10;
    uint256 public constant SCORE_PENALTY = 5;
    uint256 public constant MIN_CONFIRMATIONS = 2;
    
    // ------------------ STRUCTS ------------------
    struct NGO {
        address wallet;
        string name;
        bool isVerified;
        bool isActive;
        uint128 totalReceivedETH; // Gas optimization
        mapping(address => uint256) tokenReceived;
        uint128 score; // Gas optimization
        uint256 lastReport;
    }

    struct Donation {
        address donor;
        address ngo;
        address token;
        uint256 amount;
        uint256 timestamp;
        bool isAnonymous;
    }

    struct MultisigTransaction {
        address target;
        bytes data;
        bool executed;
        uint256 confirmations;
        mapping(address => bool) isConfirmed;
        string description;
    }

    // ------------------ STATE ------------------
    address[] public admins;
    mapping(address => bool) public isAdmin;
    uint256 public reportDeadline = 30 days;
    uint256 public requiredConfirmations;

    mapping(address => NGO) private ngos;
    mapping(uint256 => Donation) public donations;
    mapping(address => uint256[]) public donorHistory;
    mapping(address => bool) public validTokens;
    
    uint256 public donationCount;
    uint256 public transactionCount;
    mapping(uint256 => MultisigTransaction) public multisigTransactions;

    // ------------------ EVENTS ------------------
    event AdminAdded(address indexed admin);
    event AdminRemoved(address indexed admin);
    event RequiredConfirmationsChanged(uint256 newRequired);
    
    event NGORegistered(address indexed ngo, string name);
    event NGODeactivated(address indexed ngo, string reason);
    event DonationMade(address indexed donor, address indexed ngo, address token, uint256 amount, bool isAnonymous);
    event ReportSubmitted(address indexed ngo, uint256 timestamp);
    event FundsWithdrawn(address indexed ngo, address token, uint256 amount);
    event NGOScored(address indexed ngo, uint256 newScore);
    
    event TokenWhitelisted(address indexed token);
    event TokenBlacklisted(address indexed token);
    
    event MultisigTransactionSubmitted(uint256 indexed txId, address indexed submitter, string description);
    event MultisigTransactionConfirmed(uint256 indexed txId, address indexed admin);
    event MultisigTransactionRevoked(uint256 indexed txId, address indexed admin);
    event MultisigTransactionExecuted(uint256 indexed txId);
    
    event EmergencyPause();
    event EmergencyUnpause();

    // ------------------ MODIFIERS ------------------
    modifier onlyAdmin() {
        require(isAdmin[msg.sender], "Only admin can perform this action");
        _;
    }

    modifier onlyVerifiedNGO() {
        require(ngos[msg.sender].isVerified && ngos[msg.sender].isActive, "NGO not verified or inactive");
        _;
    }

    modifier validToken(address _token) {
        require(_token == address(0) || validTokens[_token], "Token not whitelisted");
        _;
    }

    modifier txExists(uint256 _txId) {
        require(_txId < transactionCount, "Transaction does not exist");
        _;
    }

    modifier notExecuted(uint256 _txId) {
        require(!multisigTransactions[_txId].executed, "Transaction already executed");
        _;
    }

    modifier notConfirmed(uint256 _txId) {
        require(!multisigTransactions[_txId].isConfirmed[msg.sender], "Transaction already confirmed");
        _;
    }

    // ------------------ CONSTRUCTOR ------------------
    constructor(address[] memory _admins, uint256 _requiredConfirmations) {
        require(_admins.length >= 3, "Minimum 3 admins required");
        require(_requiredConfirmations >= MIN_CONFIRMATIONS && _requiredConfirmations <= _admins.length, "Invalid required confirmations");

        for (uint i = 0; i < _admins.length; i++) {
            address admin = _admins[i];
            require(admin != address(0), "Invalid admin address");
            require(!isAdmin[admin], "Duplicate admin");

            isAdmin[admin] = true;
            admins.push(admin);
        }

        requiredConfirmations = _requiredConfirmations;
    }

    // ------------------ MULTISIG FUNCTIONS ------------------
    function submitTransaction(address _target, bytes memory _data, string memory _description) 
        external 
        onlyAdmin 
        returns (uint256 txId) 
    {
        txId = transactionCount++;
        MultisigTransaction storage transaction = multisigTransactions[txId];
        
        transaction.target = _target;
        transaction.data = _data;
        transaction.executed = false;
        transaction.confirmations = 0;
        transaction.description = _description;

        emit MultisigTransactionSubmitted(txId, msg.sender, _description);
    }

    function confirmTransaction(uint256 _txId) 
        external 
        onlyAdmin 
        txExists(_txId) 
        notExecuted(_txId) 
        notConfirmed(_txId) 
    {
        MultisigTransaction storage transaction = multisigTransactions[_txId];
        transaction.isConfirmed[msg.sender] = true;
        transaction.confirmations++;

        emit MultisigTransactionConfirmed(_txId, msg.sender);

        if (transaction.confirmations >= requiredConfirmations) {
            _executeTransaction(_txId);
        }
    }

    function revokeConfirmation(uint256 _txId) 
        external 
        onlyAdmin 
        txExists(_txId) 
        notExecuted(_txId) 
    {
        MultisigTransaction storage transaction = multisigTransactions[_txId];
        require(transaction.isConfirmed[msg.sender], "Transaction not confirmed by sender");

        transaction.isConfirmed[msg.sender] = false;
        transaction.confirmations--;

        emit MultisigTransactionRevoked(_txId, msg.sender);
    }

    function _executeTransaction(uint256 _txId) private {
        MultisigTransaction storage transaction = multisigTransactions[_txId];
        require(transaction.confirmations >= requiredConfirmations, "Not enough confirmations");

        transaction.executed = true;
        
        (bool success, ) = transaction.target.call(transaction.data);
        require(success, "Transaction execution failed");

        emit MultisigTransactionExecuted(_txId);
    }

    // ------------------ ADMIN MANAGEMENT ------------------
    function addAdmin(address _admin) external {
        // This should be called through multisig
        require(msg.sender == address(this), "Must be called through multisig");
        require(_admin != address(0), "Invalid admin address");
        require(!isAdmin[_admin], "Already an admin");

        isAdmin[_admin] = true;
        admins.push(_admin);

        emit AdminAdded(_admin);
    }

    function removeAdmin(address _admin) external {
        // This should be called through multisig
        require(msg.sender == address(this), "Must be called through multisig");
        require(isAdmin[_admin], "Not an admin");
        require(admins.length > requiredConfirmations, "Cannot remove admin, would break multisig");

        isAdmin[_admin] = false;
        
        // Remove from admins array
        for (uint i = 0; i < admins.length; i++) {
            if (admins[i] == _admin) {
                admins[i] = admins[admins.length - 1];
                admins.pop();
                break;
            }
        }

        emit AdminRemoved(_admin);
    }

    function changeRequiredConfirmations(uint256 _required) external {
        // This should be called through multisig
        require(msg.sender == address(this), "Must be called through multisig");
        require(_required >= MIN_CONFIRMATIONS && _required <= admins.length, "Invalid required confirmations");

        requiredConfirmations = _required;
        emit RequiredConfirmationsChanged(_required);
    }

    // ------------------ TOKEN MANAGEMENT ------------------
    function whitelistToken(address _token) external onlyAdmin {
        require(_token.isContract(), "Token must be a contract");
        require(Address.isContract(_token), "Token must be a contract");
        validTokens[_token] = true;
        emit TokenWhitelisted(_token);
    }

    function blacklistToken(address _token) external onlyAdmin {
        validTokens[_token] = false;
        emit TokenBlacklisted(_token);
    }

    // ------------------ NGO MANAGEMENT ------------------
    function registerNGO(address _wallet, string memory _name) external onlyAdmin {
        NGO storage ngo = ngos[_wallet];
        require(!ngo.isVerified, "NGO already registered");
        require(_wallet != address(0), "Invalid wallet address");
        require(bytes(_name).length > 0, "Name cannot be empty");

        ngo.wallet = _wallet;
        ngo.name = _name;
        ngo.isVerified = true;
        ngo.isActive = true;
        ngo.score = 0;
        ngo.lastReport = block.timestamp;

        emit NGORegistered(_wallet, _name);
    }

    function deactivateNGO(address _wallet, string memory _reason) external onlyAdmin {
        require(ngos[_wallet].isVerified, "NGO not registered");
        ngos[_wallet].isActive = false;
        emit NGODeactivated(_wallet, _reason);
    }

    // ------------------ DONATIONS ------------------
    function donateETH(address _ngo, bool _isAnonymous) 
        external 
        payable 
        nonReentrant 
        whenNotPaused 
        validToken(address(0)) 
    {
        require(ngos[_ngo].isVerified && ngos[_ngo].isActive, "NGO not valid");
        require(msg.value > 0, "Donation must be > 0");

        _recordDonation(_ngo, address(0), msg.value, _isAnonymous);
        ngos[_ngo].totalReceivedETH += uint128(msg.value);

        emit DonationMade(msg.sender, _ngo, address(0), msg.value, _isAnonymous);
    }

    function donateToken(address _ngo, address _token, uint256 _amount, bool _isAnonymous) 
        external 
        nonReentrant 
        whenNotPaused 
        validToken(_token) 
    {
        require(ngos[_ngo].isVerified && ngos[_ngo].isActive, "NGO not valid");
        require(_amount > 0, "Donation must be > 0");

        IERC20 token = IERC20(_token);
        require(token.transferFrom(msg.sender, address(this), _amount), "Token transfer failed");

        _recordDonation(_ngo, _token, _amount, _isAnonymous);
        ngos[_ngo].tokenReceived[_token] += _amount;

        emit DonationMade(msg.sender, _ngo, _token, _amount, _isAnonymous);
    }

    function _recordDonation(address _ngo, address _token, uint256 _amount, bool _isAnonymous) private {
        donationCount++;
        donations[donationCount] = Donation(
            msg.sender,
            _ngo,
            _token,
            _amount,
            block.timestamp,
            _isAnonymous
        );

        donorHistory[msg.sender].push(donationCount);
    }

    // ------------------ REPORTING & SCORING ------------------
    function submitReport() external onlyVerifiedNGO whenNotPaused {
        NGO storage ngo = ngos[msg.sender];
        ngo.lastReport = block.timestamp;
        
        if (ngo.score < MAX_SCORE - SCORE_REWARD) {
            ngo.score += SCORE_REWARD;
        } else {
            ngo.score = uint128(MAX_SCORE);
        }

        emit ReportSubmitted(msg.sender, block.timestamp);
        emit NGOScored(msg.sender, ngo.score);
    }

    function penalizeNGO(address _ngo) external onlyAdmin {
        NGO storage ngo = ngos[_ngo];
        require(block.timestamp > ngo.lastReport + reportDeadline, "NGO still within reporting deadline");
        
        if (ngo.score >= SCORE_PENALTY) {
            ngo.score -= SCORE_PENALTY;
        } else {
            ngo.score = 0;
        }
        
        ngo.isActive = false;
        
        emit NGOScored(_ngo, ngo.score);
        emit NGODeactivated(_ngo, "Missed reporting deadline");
    }

    // ------------------ WITHDRAWALS ------------------
    function withdrawETH(uint256 _amount) external onlyVerifiedNGO nonReentrant whenNotPaused {
        NGO storage ngo = ngos[msg.sender];
        require(_amount <= ngo.totalReceivedETH, "Exceeds NGO allocation");
        require(block.timestamp <= ngo.lastReport + reportDeadline, "Submit report before withdrawing");
        require(_amount > 0, "Amount must be > 0");

        ngo.totalReceivedETH -= uint128(_amount);

        (bool success, ) = payable(msg.sender).call{value: _amount}("");
        require(success, "ETH transfer failed");

        emit FundsWithdrawn(msg.sender, address(0), _amount);
    }

    function withdrawToken(address _token, uint256 _amount) 
        external 
        onlyVerifiedNGO 
        nonReentrant 
        whenNotPaused 
        validToken(_token) 
    {
        NGO storage ngo = ngos[msg.sender];
        require(_amount <= ngo.tokenReceived[_token], "Exceeds NGO allocation");
        require(block.timestamp <= ngo.lastReport + reportDeadline, "Submit report before withdrawing");
        require(_amount > 0, "Amount must be > 0");

        ngo.tokenReceived[_token] -= _amount;
        
        IERC20(_token).transfer(msg.sender, _amount);

        emit FundsWithdrawn(msg.sender, _token, _amount);
    }

    // ------------------ EMERGENCY FUNCTIONS ------------------
    function emergencyPause() external onlyAdmin {
        _pause();
        emit EmergencyPause();
    }

    function emergencyUnpause() external onlyAdmin {
        _unpause();
        emit EmergencyUnpause();
    }

    function emergencyWithdraw(address _token, uint256 _amount, address _to) external {
        // This should be called through multisig only in emergencies
        require(msg.sender == address(this), "Must be called through multisig");
        require(_to != address(0), "Invalid recipient");

        if (_token == address(0)) {
            (bool success, ) = payable(_to).call{value: _amount}("");
            require(success, "ETH transfer failed");
        } else {
            IERC20(_token).transfer(_to, _amount);
        }
    }

    // ------------------ VIEW FUNCTIONS ------------------
    function getNGO(address _wallet) external view returns (
        string memory name,
        bool isVerified,
        bool isActive,
        uint256 totalReceivedETH,
        uint256 score,
        uint256 lastReport
    ) {
        NGO storage ngo = ngos[_wallet];
        return (ngo.name, ngo.isVerified, ngo.isActive, ngo.totalReceivedETH, ngo.score, ngo.lastReport);
    }

    function getTokenReceived(address _wallet, address _token) external view returns (uint256) {
        return ngos[_wallet].tokenReceived[_token];
    }

    function getDonation(uint256 _id) external view returns (Donation memory) {
        return donations[_id];
    }

    function getDonorHistory(address _donor) external view returns (uint256[] memory) {
        return donorHistory[_donor];
    }

    function getAdmins() external view returns (address[] memory) {
        return admins;
    }

    function getTransactionConfirmations(uint256 _txId) external view returns (address[] memory confirmations) {
        uint256 count = 0;
        for (uint i = 0; i < admins.length; i++) {
            if (multisigTransactions[_txId].isConfirmed[admins[i]]) {
                count++;
            }
        }

        confirmations = new address[](count);
        uint256 index = 0;
        for (uint i = 0; i < admins.length; i++) {
            if (multisigTransactions[_txId].isConfirmed[admins[i]]) {
                confirmations[index] = admins[i];
                index++;
            }
        }
    }

    function isTransactionConfirmed(uint256 _txId) external view returns (bool) {
        return multisigTransactions[_txId].confirmations >= requiredConfirmations;
    }

    // ------------------ UTILITY FUNCTIONS ------------------
    function updateReportDeadline(uint256 _newDeadline) external {
        // This should be called through multisig
        require(msg.sender == address(this), "Must be called through multisig");
        require(_newDeadline >= 7 days && _newDeadline <= 90 days, "Deadline must be between 7 and 90 days");
        
        reportDeadline = _newDeadline;
    }

    // Receive function to accept ETH
    receive() external payable {
        // This allows the contract to receive ETH directly
        // Could be used for donations to a general fund managed by admins
    }
}