pragma circom 2.1.9;

// claim-auth@1 — proves knowledge of a private 2-field preimage whose
// Poseidon(2) digest equals `digest`, while cryptographically binding the
// intended payout `recipient` address (uint160) into the Groth16 public signals.
//
// Public signals: [digest, recipientPub].
// Both are bound in the Groth16 vk_x linear combination so an attacker cannot
// redirect a proved claim to a different recipient (ZKP-007).
include "circomlib/circuits/poseidon.circom";

template ClaimAuth() {
    signal input preimage[2];
    signal input recipient;
    signal output digest;
    signal output recipientPub;

    component h = Poseidon(2);
    h.inputs[0] <== preimage[0];
    h.inputs[1] <== preimage[1];
    digest <== h.out;
    recipientPub <== recipient;
}

component main = ClaimAuth();
