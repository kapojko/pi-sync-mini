/**
 * SigV4 correctness against AWS-published vectors (PLAN §6):
 * - "get-vanilla" from the official AWS SigV4 test suite (awslabs/aws-c-auth,
 *   tests/aws-signing-test-suite/v4) — generic service, no payload.
 * - S3 docs "GET Object" example (docs.aws.amazon.com/AmazonS3 —
 *   sig-v4-header-based-auth): includes the canonical-request hash intermediate.
 * - S3 docs "PUT Object" example: body hash, "$" → %24 encoding, extra headers.
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
	normalizeEndpoint,
	objectPath,
	parseS3ErrorBody,
	signRequest,
	uriEncode,
} from "../extensions/sync-mini/s3.ts";

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test("uriEncode: RFC 3986 byte-wise per AWS docs", () => {
	assert.equal(uriEncode("abcXYZ019-._~"), "abcXYZ019-._~"); // unreserved pass through
	assert.equal(uriEncode(" "), "%20"); // space is %20, never +
	assert.equal(uriEncode("a b"), "a%20b");
	assert.equal(uriEncode("$"), "%24");
	assert.equal(uriEncode("/"), "/"); // slashes preserved by default (object paths)
	assert.equal(uriEncode("/", true), "%2F");
	assert.equal(uriEncode("ю"), "%D1%8E"); // UTF-8 bytes, uppercase hex
	assert.equal(uriEncode("a+b=c&d"), "a%2Bb%3Dc%26d");
});

test("AWS vector: get-vanilla (official suite, service=service)", () => {
	const r = signRequest({
		method: "GET",
		path: "/",
		headers: { host: "example.amazonaws.com", "x-amz-date": "20150830T123600Z" },
		bodyHash: EMPTY_SHA256,
		region: "us-east-1",
		service: "service",
		accessKeyId: "AKIDEXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		amzDate: "20150830T123600Z",
	});
	assert.equal(
		r.signature,
		"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
	);
	assert.ok(r.authorization.startsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request,"));
	assert.ok(r.authorization.includes("SignedHeaders=host;x-amz-date,"));
});

test("AWS vector: S3 GET Object (docs example; Range + content-sha signed)", () => {
	const r = signRequest({
		method: "GET",
		path: "/test.txt",
		headers: {
			host: "examplebucket.s3.amazonaws.com",
			range: "bytes=0-9",
			"x-amz-content-sha256": EMPTY_SHA256,
			"x-amz-date": "20130524T000000Z",
		},
		bodyHash: EMPTY_SHA256,
		region: "us-east-1",
		service: "s3",
		accessKeyId: "AKIAIOSFODNN7EXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		amzDate: "20130524T000000Z",
	});
	// Intermediate published on the AWS docs page:
	assert.equal(
		createHash("sha256").update(r.canonicalRequest, "utf8").digest("hex"),
		"7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972",
	);
	assert.equal(r.signature, "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
	assert.equal(
		r.authorization,
		"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request," +
			"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date," +
			"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
	);
});

test("AWS vector: S3 PUT Object (body hash, $ encoding, date + storage-class)", () => {
	const body = "Welcome to Amazon S3.";
	const bodyHash = createHash("sha256").update(body, "utf8").digest("hex");
	assert.equal(bodyHash, "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072");

	const r = signRequest({
		method: "PUT",
		path: "/test$file.text",
		headers: {
			date: "Fri, 24 May 2013 00:00:00 GMT",
			host: "examplebucket.s3.amazonaws.com",
			"x-amz-content-sha256": bodyHash,
			"x-amz-date": "20130524T000000Z",
			"x-amz-storage-class": "REDUCED_REDUNDANCY",
		},
		bodyHash,
		region: "us-east-1",
		service: "s3",
		accessKeyId: "AKIAIOSFODNN7EXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		amzDate: "20130524T000000Z",
	});
	assert.ok(r.canonicalRequest.includes("/test%24file.text"), "$ must encode to %24");
	// Intermediate published on the AWS docs page:
	assert.equal(
		createHash("sha256").update(r.canonicalRequest, "utf8").digest("hex"),
		"9e0e90d9c76de8fa5b200d8c849cd5b8dc7a3be3951ddb7f6a76b4158342019d",
	);
	assert.equal(r.signature, "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");
});

test("signRequest: mixed-case header names canonicalize + sort", () => {
	const a = signRequest({
		method: "GET",
		path: "/",
		headers: { "X-Amz-Date": "20150830T123600Z", Host: "example.amazonaws.com" },
		bodyHash: EMPTY_SHA256,
		region: "us-east-1",
		service: "service",
		accessKeyId: "AKIDEXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		amzDate: "20150830T123600Z",
	});
	assert.equal(
		a.signature,
		"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
	);
});

test("signRequest: missing host throws", () => {
	assert.throws(
		() =>
			signRequest({
				method: "GET",
				path: "/",
				headers: { "x-amz-date": "20150830T123600Z" },
				bodyHash: EMPTY_SHA256,
				region: "us-east-1",
				service: "s3",
				accessKeyId: "x",
				secretAccessKey: "y",
				amzDate: "20150830T123600Z",
			}),
		/host header required/,
	);
});

test("normalizeEndpoint: strips trailing slash + default ports, rejects junk", () => {
	assert.equal(normalizeEndpoint("https://s3.example.com"), "https://s3.example.com");
	assert.equal(normalizeEndpoint("https://s3.example.com/"), "https://s3.example.com");
	assert.equal(normalizeEndpoint("https://s3.example.com:443"), "https://s3.example.com");
	assert.equal(normalizeEndpoint("http://127.0.0.1:9000/"), "http://127.0.0.1:9000");
	assert.equal(normalizeEndpoint("https://s3.example.com:8443"), "https://s3.example.com:8443");
	assert.equal(normalizeEndpoint("https://S3.Example.com"), "https://s3.example.com"); // host lowercased
	assert.throws(() => normalizeEndpoint("ftp://x"), /http\(s\)/);
	assert.throws(() => normalizeEndpoint("not a url"), /invalid endpoint/);
	assert.throws(() => normalizeEndpoint("http://s3.example.com"), /HTTPS/);
	assert.throws(() => normalizeEndpoint("https://s3.example.com/bucket"), /path/);
});

test("objectPath: path-style, per-segment encoding, prefix slash-trim", () => {
	assert.equal(
		objectPath("mybucket", "pi-config/yuryk", "snapshot.enc"),
		"/mybucket/pi-config/yuryk/snapshot.enc",
	);
	assert.equal(objectPath("b", "/a/b/", "k.json"), "/b/a/b/k.json");
	assert.equal(objectPath("b", "", "snapshot.enc"), "/b/snapshot.enc");
	assert.equal(objectPath("b", "a b", "k"), "/b/a%20b/k");
});

test("parseS3ErrorBody: extracts Code + Message; null on empty/junk", () => {
	const xml = Buffer.from(
		'<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidRequestException</Code><Message>The region you specified is not valid.</Message></Error>',
		"utf8",
	);
	assert.equal(
		parseS3ErrorBody(xml),
		"InvalidRequestException: The region you specified is not valid.",
	);
	assert.equal(parseS3ErrorBody(null), null);
	assert.equal(parseS3ErrorBody(Buffer.from("", "utf8")), null);
	assert.equal(parseS3ErrorBody(Buffer.from("not xml at all", "utf8")), null);
});