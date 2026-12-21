import assert from "assert";

import {
    FetchRequest, JsonRpcProvider, Signature, Transaction, Wallet,
    concat, encodeRlp, id, isError, keccak256, recoverAddress, toBeArray, toUtf8Bytes, toUtf8String,
    zeroPadValue
} from "../index.js";


// A BSC transaction which includes an Authorization with a yParity of 0xbc. The
// Authorization is invalid (and ignored on-chain), but is still part of the
// transaction. See https://github.com/ethers-io/ethers.js/issues/5234
const transactionHash = "0xad2d0906db7e9f71ec7c0729f33462700b9e0e2e2e1f21ebd517016624957df5";
const rawTransaction = "0x04f901af38408402faf0808405f5e100830dbba094b547fd3b164950f91a339ce6bc5415ed7285700e80b8e437d12719000000000000000000000000000000000000000000000000000000000000004000000000000000000000000063dc61304ace496b584068d0e3567dca333f35ef000000000000000000000000000000000000000000000000000000000000000400000000000000000000000055d398326f99059ff775485246999027b31979550000000000000000000000000e09fabb73bd3ade0a17ecc321fd13a19e81ce820000000000000000000000002c3a8ee94ddd97244a93bc48298f97d2c412f7db000000000000000000000000bb4cdb9cbd36b01bd1cbaebf2de08d9173bc095cc0f85df85b3894365ba4ce56e75ed5145c16f09fd1b2456e962f458081bca0c143ea056dd2f62a128808cc0c47d9477f9080c080a037437ba52140dbac1d7da0c65cdb58531e038930c82314817f91cb8d8ea36a2bd0a001e134479d567b859580a09f0c34bfaf213811817a9cbbebbc6bc57782edc497cac2f20a3c07154e001b02a073c1d638743466c5fc0a1ce8426ba491fc7903e74bdd1b2af0d2d3e9a3521841";

// The result of eth_getTransactionByHash for the transaction above
const transactionResponse = {
    "type": "0x4",
    "chainId": "0x38",
    "nonce": "0x40",
    "gas": "0xdbba0",
    "maxFeePerGas": "0x5f5e100",
    "maxPriorityFeePerGas": "0x2faf080",
    "to": "0xb547fd3b164950f91a339ce6bc5415ed7285700e",
    "value": "0x0",
    "accessList": [],
    "authorizationList": [
        {
            "chainId": "0x38",
            "address": "0x365ba4ce56e75ed5145c16f09fd1b2456e962f45",
            "nonce": "0x0",
            "yParity": "0xbc",
            "r": "0xc143ea056dd2f62a128808cc0c47d9477f9080c080a037437ba52140dbac1d7d",
            "s": "0xc65cdb58531e038930c82314817f91cb8d8ea36a2bd0a001e134479d567b8595"
        }
    ],
    "input": "0x37d12719000000000000000000000000000000000000000000000000000000000000004000000000000000000000000063dc61304ace496b584068d0e3567dca333f35ef000000000000000000000000000000000000000000000000000000000000000400000000000000000000000055d398326f99059ff775485246999027b31979550000000000000000000000000e09fabb73bd3ade0a17ecc321fd13a19e81ce820000000000000000000000002c3a8ee94ddd97244a93bc48298f97d2c412f7db000000000000000000000000bb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c",
    "r": "0x9f0c34bfaf213811817a9cbbebbc6bc57782edc497cac2f20a3c07154e001b02",
    "s": "0x73c1d638743466c5fc0a1ce8426ba491fc7903e74bdd1b2af0d2d3e9a3521841",
    "yParity": "0x0",
    "v": "0x0",
    "hash": "0xad2d0906db7e9f71ec7c0729f33462700b9e0e2e2e1f21ebd517016624957df5",
    "blockHash": "0x4913244e5c6f4ee74a399e25ac476caab8aa7a5698b676dc01ec05cfd4f81aa0",
    "blockNumber": "0x808c1d4",
    "transactionIndex": "0x2d",
    "from": "0x3983e854ec290c53c23c3d99632451f5b3210f21",
    "gasPrice": "0x2faf080",
    "blockTimestamp": "0x6b00e665"
};

// The unsigned transaction; i.e. the raw transaction without its signature
// (yParity, r and s; 67 bytes), which requires adjusting the list length
const unsignedTransaction = ("0x04f9016c" + rawTransaction.substring(10, 10 + (364 * 2)));

const authorizationAddress = "0x365ba4ce56e75ed5145c16f09fd1b2456e962f45";

function getAuthorizationSignature(tx: Transaction): Signature {
    const auths = tx.authorizationList;
    assert.ok(auths, "authorizationList");
    assert.equal(auths.length, 1, "authorizationList.length");
    return auths[0].signature;
}

// The yParity a signature was parsed with, if it was not 0 or 1
function getNetworkYParity(sig: Signature): null | string {
    const value = sig.networkYParity;
    return ((value != null) ? value.toString(): null);
}

function createProvider(process: (method: string, params: Array<any>) => any): JsonRpcProvider {
    const req = new FetchRequest("http:/\/localhost:8082/");
    req.getUrlFunc = async (_req) => {
        const payload = JSON.parse(toUtf8String(_req.hasBody() ? _req.body: ""));

        const processReq = (r: { id: any, method: string, params: Array<any> }) => {
            let result = process(r.method, r.params);
            if (result === undefined && r.method === "eth_chainId") { result = "0x38"; }
            if (result === undefined) { throw new Error(`unsupported method: ${ r.method }`); }
            return { id: r.id, result, jsonrpc: "2.0" };
        };

        const resp = Array.isArray(payload) ? payload.map(processReq): processReq(payload);

        return {
            statusCode: 200, statusMessage: "OK", headers: { },
            body: toUtf8Bytes(JSON.stringify(resp))
        };
    };

    return new JsonRpcProvider(req, undefined, { cacheTimeout: -1 });
}

describe("Tests Authorization List with an invalid yParity", function() {
    it("parses an invalid yParity from a raw transaction", function() {
        const tx = Transaction.from(rawTransaction);
        const auths = tx.authorizationList;
        assert.ok(auths, "authorizationList");
        assert.equal(auths.length, 1, "authorizationList.length");

        const auth = auths[0];
        assert.equal(auth.address.toLowerCase(), authorizationAddress, "auth.address");
        assert.equal(auth.chainId, 56n, "auth.chainId");
        assert.equal(auth.nonce, 0n, "auth.nonce");

        // The value is preserved and the signature is flagged as invalid
        assert.equal(getNetworkYParity(auth.signature), "188", "networkYParity");
        assert.equal(auth.signature.isValid(), false, "signature.isValid");
        assert.equal(tx.isValid(), false, "tx.isValid");

        // ...which allows the transaction to be re-serialized and hashed
        assert.equal(tx.serialized, rawTransaction, "serialized");
        assert.equal(tx.hash, transactionHash, "hash");
        assert.equal(tx.unsignedHash, keccak256(unsignedTransaction), "unsignedHash");
    });

    it("parses an invalid yParity from a JSON-RPC response", async function() {
        const blockResponse = Object.assign({
            hash: "0x4913244e5c6f4ee74a399e25ac476caab8aa7a5698b676dc01ec05cfd4f81aa0",
            parentHash: id("parent"),
            number: "0x808c1d4",
            timestamp: "0x6b00e665",
            nonce: "0x0000000000000000",
            difficulty: "0x0",
            gasLimit: "0x0",
            gasUsed: "0x0",
            extraData: "0x",
        }, { transactions: [ transactionResponse ] });

        const provider = createProvider((method, params) => {
            switch (method) {
                case "eth_getTransactionByHash":
                    assert.deepEqual(params, [ transactionHash ], "params");
                    return transactionResponse;
                case "eth_getBlockByNumber":
                    assert.deepEqual(params, [ "0x808c1d4", true ], "params");
                    return blockResponse;
            }
            return undefined;
        });

        try {
            const tx = await provider.getTransaction(transactionHash);
            assert.ok(tx, "transaction");
            assert.equal(tx.type, 4, "type");
            assert.equal(getNetworkYParity(getAuthorizationSignature(Transaction.from(tx))), "188", "networkYParity");

            // The scenario from the issue
            assert.equal(Transaction.from(tx).unsignedHash, keccak256(unsignedTransaction), "unsignedHash");

            const block = await provider.getBlock(134791636, true);
            assert.ok(block, "block");
            const prefetched = block.prefetchedTransactions;
            assert.equal(prefetched.length, 1, "prefetchedTransactions.length");
            assert.equal(Transaction.from(prefetched[0]).unsignedHash, keccak256(unsignedTransaction), "unsignedHash");
        } finally {
            provider.destroy();
        }
    });

    it("preserves an invalid yParity when cloned or converted to JSON", function() {
        const sig = getAuthorizationSignature(Transaction.from(rawTransaction));

        assert.equal(getNetworkYParity(sig.clone()), "188", "clone");

        const json = JSON.parse(JSON.stringify(sig));
        assert.equal(json.networkYParity, "188", "toJSON");
        assert.equal(getNetworkYParity(Signature.from(json)), "188", "from");
    });

    it("does not throw when displayed", function() {
        const output = Transaction.from(rawTransaction).toString();
        assert.ok(output.includes("valid: false"), "toString");
    });

    it("rejects using an invalid yParity to recover an address", function() {
        const sig = getAuthorizationSignature(Transaction.from(rawTransaction));
        assert.throws(() => recoverAddress(id("test"), sig), (error: any) => {
            return isError(error, "INVALID_ARGUMENT");
        }, "recoverAddress");
    });

    it("rejects an invalid yParity created by a developer", function() {
        const signature = { r: id("r"), s: id("s"), yParity: 188 };

        assert.throws(() => Signature.from(<any>signature), (error: any) => {
            return (isError(error, "INVALID_ARGUMENT") &&
                error.message.startsWith("invalid yParity"));
        }, "Signature.from");

        assert.throws(() => Transaction.from(<any>{
            type: 4, to: authorizationAddress, nonce: 7, gasLimit: 1000000,
            maxFeePerGas: 2, maxPriorityFeePerGas: 1, chainId: 56,
            authorizationList: [ { address: authorizationAddress, nonce: 0, chainId: 56, signature } ]
        }), (error: any) => {
            return (isError(error, "INVALID_ARGUMENT") &&
                error.message.startsWith("invalid yParity"));
        }, "Transaction.from");
    });

    it("creates a signature from network values", function() {
        const s = zeroPadValue("0x1234", 32);

        const valid = Signature.fromNetwork({ r: id("r"), s, yParity: 1 });
        assert.equal(valid.isValid(), true, "valid.isValid");
        assert.equal(valid.yParity, 1, "valid.yParity");
        assert.equal(getNetworkYParity(valid), null, "valid.networkYParity");

        const invalid = Signature.fromNetwork({ r: id("r"), s, yParity: 188 });
        assert.equal(invalid.isValid(), false, "invalid.isValid");
        assert.equal(getNetworkYParity(invalid), "188", "invalid.networkYParity");

        assert.throws(() => Signature.fromNetwork({ r: id("r"), s, yParity: -1 }), (error: any) => {
            return isError(error, "INVALID_ARGUMENT");
        }, "negative yParity");
    });

    it("normalizes geth-style yParity encodings", async function() {
        for (const [ encoded, parity ] of <Array<[ string, 0 | 1 ]>>[
            [ "0x1b", 0 ], [ "0x1c", 1 ]
        ]) {
            const response = JSON.parse(JSON.stringify(transactionResponse));
            response.authorizationList[0].yParity = encoded;

            const provider = createProvider((method) => {
                if (method === "eth_getTransactionByHash") { return response; }
                return undefined;
            });

            try {
                const tx = await provider.getTransaction(transactionHash);
                assert.ok(tx, "transaction");

                const sig = getAuthorizationSignature(<any>tx);
                assert.equal(sig.yParity, parity, "yParity");
                assert.equal(getNetworkYParity(sig), null, "networkYParity");
            } finally {
                provider.destroy();
            }
        }
    });

    it("rejects a JSON-RPC response inconsistent with its signature", async function() {
        // A node reporting a different yParity than the signed bytes contain
        // cannot be re-hashed consistently
        const response = JSON.parse(JSON.stringify(transactionResponse));
        response.authorizationList[0].yParity = "0x1b";

        const provider = createProvider((method) => {
            if (method === "eth_getTransactionByHash") { return response; }
            return undefined;
        });

        try {
            const tx = await provider.getTransaction(transactionHash);
            assert.ok(tx, "transaction");

            assert.throws(() => Transaction.from(tx), (error: any) => {
                return (isError(error, "INVALID_ARGUMENT") && error.message.startsWith("hash mismatch"));
            }, "hash mismatch");
        } finally {
            provider.destroy();
        }
    });

    it("preserves an invalid yParity when preparing an RPC transaction", function() {
        const provider = createProvider((method) => {
            if (method === "eth_chainId") { return "0x38"; }
            return undefined;
        });

        try {
            const rpcTx = <any>provider.getRpcTransaction(<any>Transaction.from(rawTransaction));
            const auths = rpcTx.authorizationList;
            assert.ok(Array.isArray(auths) && auths.length === 1, "authorizationList");

            // The raw values are passed through, so the request matches the network
            assert.equal(auths[0].yParity, "0xbc", "yParity");
            assert.equal(auths[0].s, transactionResponse.authorizationList[0].s, "s");
            assert.equal(auths[0].r, transactionResponse.authorizationList[0].r, "r");
        } finally {
            provider.destroy();
        }
    });

    for (const yParity of [ 0, 1, 2, 3, 27, 28, 188, (2n ** 200n) + 1n ]) {
        const valid = (yParity === 0 || yParity === 1);

        it(`preserves the Authorization yParity: ${ yParity }`, async function() {
            const authorization = [
                toBeArray(56), toBeArray(authorizationAddress),
                toBeArray(0), toBeArray(yParity), toBeArray(id("r")), toBeArray(zeroPadValue("0x1234", 32))
            ];

            const raw = concat([ "0x04", encodeRlp([
                toBeArray(56), toBeArray(7), toBeArray(1), toBeArray(2), toBeArray(1000000),
                toBeArray("0xb547fd3b164950f91a339ce6bc5415ed7285700e"), toBeArray(0), "0x",
                [ ], [ authorization ]
            ]) ]);

            const tx = Transaction.from(raw);
            const sig = getAuthorizationSignature(tx);

            assert.equal(sig.isValid(), valid, "signature.isValid");
            assert.equal(tx.isValid(), valid, "tx.isValid");
            assert.equal(getNetworkYParity(sig), (valid ? null: String(yParity)), "networkYParity");
            if (valid) { assert.equal(sig.yParity, yParity, "yParity"); }

            assert.equal(tx.unsignedSerialized, raw, "unsignedSerialized");
            assert.equal(tx.unsignedHash, keccak256(raw), "unsignedHash");

            // The transaction can still be signed and parsed
            const signed = await new Wallet(id("wallet")).signTransaction(tx);
            assert.equal(Transaction.from(signed).serialized, signed, "signed");

            if (!valid) {
                const check = (error: any) => (isError(error, "INVALID_ARGUMENT") &&
                    error.message.startsWith("invalid yParity"));
                assert.throws(() => sig.yParity, check, "yParity");
                assert.throws(() => sig.v, check, "v");
                assert.throws(() => recoverAddress(id("test"), sig), check, "recoverAddress");
            }
        });
    }
});
