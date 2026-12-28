package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.nodes.StoredNode
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** Crypto sources (`crypto-algorithm`) and sinks (`crypto-generate`) tagged by [[EasyTagsPass]] for
  * JavaScript/TypeScript (`node:crypto`, WebCrypto `crypto.subtle`, `jsonwebtoken`) and negative
  * cases (AppThreat/chen#355).
  */
class JsCryptoTagsTests extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    cpg

  private def generated(cpg: Cpg): Set[String] =
      cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet

  "JavaScript crypto tagging" should {
      "tag node:crypto, crypto.subtle and jsonwebtoken operations and algorithm literals" in {
          val cpg = tagged(code(
            """import crypto from "node:crypto";
              |import jwt from "jsonwebtoken";
              |
              |function seal(data, key, iv) {
              |  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
              |  const sealed = cipher.update(data);
              |  const tail = cipher.final();
              |  const h = crypto.createHash("sha256");
              |  const tok = jwt.sign({ sub: "u" }, key, { algorithm: "HS256" });
              |  return [sealed, tail, h, tok];
              |}
              |
              |async function webDigest(buf) {
              |  return crypto.subtle.digest("SHA-256", buf);
              |}
              |""".stripMargin,
            "crypto.js"
          ))

          val genCalls = cpg.call.where(_.tag.nameExact("crypto-generate")).name.toSet
          (genCalls should contain).allOf(
            "createCipheriv",
            "update",
            "final",
            "createHash",
            "sign",
            "digest"
          )

          val algoLiterals = cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet
          algoLiterals shouldBe Set("\"aes-256-gcm\"", "\"sha256\"", "\"HS256\"", "\"SHA-256\"")
      }

      "give a node matched by two rules or two passes each crypto tag name once" in {
          val cpg = code(
            """import crypto from "node:crypto";
              |
              |function seal(data, key, iv) {
              |  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
              |  return cipher.update(data);
              |}
              |""".stripMargin,
            "twice.js"
          )
          new ChennaiTagsPass(cpg).createAndApply()
          new EasyTagsPass(cpg).createAndApply()
          new EasyTagsPass(cpg).createAndApply()

          val cryptoTags = cpg.all.collect { case n: StoredNode => n }.flatMap(n =>
              n.tag.name.l.filter(_.startsWith("crypto")).map(t => (n.id(), t))
          ).l
          cryptoTags should not be empty
          cryptoTags.distinct.size shouldBe cryptoTags.size
          cpg.call.nameExact("createCipheriv").tag.nameExact("crypto").size shouldBe 1
      }

      "not tag sign or digest on a non-crypto object" in {
          val cpg = tagged(code(
            """class Document {
              |  sign(data) { return data; }
              |  digest(data) { return data; }
              |}
              |function run(data) {
              |  const doc = new Document();
              |  return doc.sign(doc.digest(data));
              |}
              |""".stripMargin,
            "doc.js"
          ))

          cpg.call.where(_.tag.nameExact("crypto")).l shouldBe empty
          cpg.call.where(_.tag.nameExact("crypto-generate")).l shouldBe empty
          cpg.call.where(_.tag.nameExact("crypto-algorithm")).l shouldBe empty
      }

      "tag WebCrypto operations however crypto.subtle is bound" in {
          val cpg = tagged(code(
            """const { subtle } = require('node:crypto');
              |import { subtle as fromImport, webcrypto } from 'node:crypto';
              |import * as nc from 'node:crypto';
              |const { subtle: fromGlobal } = globalThis.crypto;
              |const alias = crypto.subtle;
              |const viaWeb = webcrypto.subtle;
              |async function injected(crypto) { await crypto.subtle.generateKey('Ed25519', false, []); }
              |async function run(k, d) {
              |  await subtle.encrypt({ name: 'AES-GCM' }, k, d);
              |  await fromImport.decrypt({ name: 'AES-GCM' }, k, d);
              |  await webcrypto.subtle.sign('HMAC', k, d);
              |  await nc.webcrypto.subtle.verify('HMAC', k, d);
              |  await nc.subtle.digest('SHA-1', d);
              |  await fromGlobal.wrapKey('raw', k, k, 'AES-KW');
              |  await alias.unwrapKey('raw', d, k, 'AES-KW');
              |  await viaWeb.encapsulateBits('ML-KEM-768', k);
              |  await globalThis.crypto.subtle.decapsulateKey('ML-KEM-768', k, d, 'AES-GCM', true, []);
              |  crypto.getRandomValues(d);
              |  await subtle.importKey('raw', d, 'AES-GCM', true, []);
              |}
              |""".stripMargin,
            "webcrypto.ts"
          ))

          (generated(cpg) should contain).allOf(
            "encrypt",
            "decrypt",
            "sign",
            "verify",
            "digest",
            "wrapKey",
            "unwrapKey",
            "encapsulateBits",
            "decapsulateKey",
            "getRandomValues",
            "generateKey"
          )
          generated(cpg) should not contain "importKey"
          cpg.call.nameExact("importKey").tag.name.l should contain("crypto")
      }

      "tag the operations of node:crypto's one-shot functions" in {
          val cpg = tagged(code(
            """import { hash, argon2, argon2Sync, encapsulate, decapsulate, randomUUID, randomInt,
              |  randomFill, createSecretKey, createPublicKey } from 'node:crypto';
              |function run(k, d) {
              |  hash('sha1', d); argon2('argon2id', {}, d); argon2Sync('argon2id', {});
              |  encapsulate(k); decapsulate(k, d); randomUUID(); randomInt(9); randomFill(d, k);
              |  createSecretKey(d); createPublicKey(k);
              |}
              |""".stripMargin,
            "oneshot.js"
          ))

          generated(cpg) shouldBe Set(
            "hash",
            "argon2",
            "argon2Sync",
            "encapsulate",
            "decapsulate",
            "randomUUID",
            "randomInt",
            "randomFill"
          )
          (cpg.call.where(_.tag.nameExact("crypto")).name.toSet should contain)
              .allOf("createSecretKey", "createPublicKey")
      }

      "tag the operations of the crypto libraries" in {
          val cpg = tagged(code(
            """import CryptoJS from 'crypto-js';
              |import sha from 'crypto-js/sha256';
              |import forge from 'node-forge';
              |import nacl from 'tweetnacl';
              |import { sha256 } from '@noble/hashes/sha2.js';
              |import { secp256k1 } from '@noble/curves/secp256k1';
              |import { gcm } from '@noble/ciphers/aes.js';
              |import * as bc from '@node-rs/bcrypt';
              |import { hash as ahash } from '@node-rs/argon2';
              |import { compare } from 'bcrypt-ts';
              |import { SignJWT, jwtDecrypt, compactDecrypt, flattenedDecrypt, generalDecrypt,
              |  CompactEncrypt, FlattenedSign } from 'jose';
              |async function run(k, d) {
              |  CryptoJS.AES.encrypt(d, k); CryptoJS.SHA256(d); CryptoJS.HmacSHA1(d, k);
              |  CryptoJS.PBKDF2(d, k); CryptoJS.lib.WordArray.random(16); sha(d);
              |  forge.cipher.createCipher('AES-GCM', k); forge.md.sha1.create();
              |  forge.pki.rsa.generateKeyPair(2048); forge.pkcs5.pbkdf2(d, k, 1, 16);
              |  forge.random.getBytesSync(16);
              |  nacl.secretbox(d, k, k); nacl.sign.detached(d, k); nacl.box.keyPair();
              |  sha256(d); secp256k1.getSharedSecret(d, k); gcm(k, d).decrypt(d);
              |  bc.verify(d, k); ahash(d); compare(d, k);
              |  await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).sign(k);
              |  await new CompactEncrypt(d).setProtectedHeader({ alg: 'dir' }).encrypt(k);
              |  const fs = new FlattenedSign(d); await fs.sign(k);
              |  await jwtDecrypt(d, k); await compactDecrypt(d, k);
              |  await flattenedDecrypt(d, k); await generalDecrypt(d, k);
              |}
              |""".stripMargin,
            "libs.ts"
          ))

          val found = cpg.call.where(_.tag.nameExact("crypto-generate")).code.toSet
          List(
            "CryptoJS.AES.encrypt(d, k)",
            "CryptoJS.SHA256(d)",
            "CryptoJS.HmacSHA1(d, k)",
            "CryptoJS.PBKDF2(d, k)",
            "CryptoJS.lib.WordArray.random(16)",
            "sha(d)",
            "forge.cipher.createCipher('AES-GCM', k)",
            "forge.md.sha1.create()",
            "forge.pki.rsa.generateKeyPair(2048)",
            "forge.pkcs5.pbkdf2(d, k, 1, 16)",
            "forge.random.getBytesSync(16)",
            "nacl.secretbox(d, k, k)",
            "nacl.sign.detached(d, k)",
            "nacl.box.keyPair()",
            "sha256(d)",
            "secp256k1.getSharedSecret(d, k)",
            "gcm(k, d).decrypt(d)",
            "bc.verify(d, k)",
            "ahash(d)",
            "compare(d, k)",
            "new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).sign(k)",
            "new CompactEncrypt(d).setProtectedHeader({ alg: 'dir' }).encrypt(k)",
            "fs.sign(k)",
            "jwtDecrypt(d, k)",
            "compactDecrypt(d, k)",
            "flattenedDecrypt(d, k)",
            "generalDecrypt(d, k)"
          ).filterNot(found.contains) shouldBe Nil
      }

      "not tag a project's own hash, encrypt or subtle" in {
          val cpg = tagged(code(
            """export function hash(d) { return d; }
              |export function encrypt(d) { return d; }
              |""".stripMargin,
            "src/own.ts"
          ).moreCode(
            """import { hash, encrypt } from './own.js';
              |import { decrypt, randomUUID } from './gone';
              |const subtle = { encrypt: (d) => d, digest: (d) => d };
              |const store = { subtle };
              |class SignJWT { sign(d) { return d; } }
              |export function run(d) {
              |  hash(d); encrypt(d); decrypt(d); randomUUID();
              |  subtle.encrypt(d); subtle.digest(d); store.subtle.encrypt(d);
              |  return new SignJWT().sign(d);
              |}
              |""".stripMargin,
            "src/index.ts"
          ))

          cpg.call.where(_.tag.name("crypto.*")).code.l shouldBe Nil
      }

      "tag the literal behind a constant algorithm" in {
          val cpg = tagged(code(
            """import { createHash, subtle } from 'node:crypto';
              |const ALG = 'AES-GCM';
              |const DIGEST = 'sha1';
              |let mutable = 'sha512';
              |mutable = pick();
              |export function run(k, d, chosen) {
              |  subtle.encrypt({ name: ALG }, k, d);
              |  createHash(DIGEST);
              |  createHash(mutable);
              |  createHash(chosen);
              |}
              |""".stripMargin,
            "constant.js"
          ))

          cpg.literal.where(_.tag.nameExact("crypto-algorithm")).code.toSet shouldBe
              Set("\"AES-GCM\"", "\"sha1\"")
      }
  }
end JsCryptoTagsTests
