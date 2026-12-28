# Lesson 20: The Security Tagger Vocabulary

### Learning Objective

Know which tags the shipped passes write, which pass writes them in each language, and how the
dataflow engine and atom's reachables command consume them, so a custom traversal or a custom
tagger speaks the same vocabulary.

### Pre-requisites

- Familiarity with Lesson 11 (the tag API: `newTagNode(...).store()`).
- A built atom file whose taggers have run (`atom -l <lang> -o app.atom ...`).

### Conceptual Background

Every security query in the stack is tag-driven. The passes write the tags; `ChennaiTagsPass`
declares nothing for the categories it does not know, the dataflow engine reads them as
sources, sinks and sanitiser boundaries, and atom's reachables command takes its `--source-tag`
and `--sink-tag` values from the same pool. The vocabulary:

| Tag                                                                                      | Written by                                   | Meaning                                                                             |
| ---------------------------------------------------------------------------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------- |
| `framework-input`                                                                        | `ChennaiTagsPass` recognizers per language   | Attacker-controlled data entering a handler                                         |
| `framework-route`                                                                        | `ChennaiTagsPass`                            | Route registrations; route parameters carry `framework-input`                       |
| `framework-output`                                                                       | `ChennaiTagsPass`                            | Values written back to a client                                                     |
| `service-ingress`                                                                        | `DomRecognizer` and friends                  | Remote content the application fetched (responses, WebSocket messages, Web Storage) |
| `service-egress`                                                                         | JVM/Android taggers                          | Device data reaching internet-facing SDKs                                           |
| `library-call`                                                                           | `ChennaiTagsPass` (`DependencyBoundary`)     | Calls into dependency code; SBOM attribution adds `pkg:*` purl tags                 |
| `http-client`, `ssrf`                                                                    | recognizers and `EasyTagsPass` sink families | Requests whose URL a value decides                                                  |
| `sql`, `file-io`, `code-execution`, `shell-exec`, `reflection`, `unsafe-deserialization` | `EasyTagsPass` per-language sink families    | Classic sink categories                                                             |
| `validation`, `sanitization`, `sanitizer`, `encode`, `db-read`                           | `EasyTagsPass`, `ChennaiTagsPass`            | Flow barriers: the `appsec` profile drops flows passing through them                |
| `template-injection`                                                                     | `NodeRecognizer` (JavaScript)                | Computed source handed to a template engine                                         |
| `crypto`, `crypto-generate`, `crypto-algorithm`                                          | `EasyTagsPass` (every language)              | Crypto library boundaries, operations, algorithm specifications (below)             |
| `crypto-tls-config`                                                                      | `TlsConfigTags` (Java, Python, C/C++, PHP, Ruby) | TLS versions, cipher suites and groups set in code, and TLS constants (below)    |
| `pii-*`, `sensitive-data`, `gdpr`, `pci-dss`, `hipaa`, `ccpa`, `secret`                  | `PiiTagsPass` (JVM frontends)                | Personal and regulated data                                                         |
| `tracker`, `adware`                                                                      | `TrackersTagsPass` (JVM frontends)           | Analytics and advertising SDK calls                                                 |
| `ai-llm`, `ai-invoke`, `ai-prompt`                                                       | Python and Java framework taggers            | Model invocations and prompt builders                                               |
| `mcp-tool`, `mcp-input`                                                                  | framework recognizers                        | MCP tool entrypoints and their client-facing arguments                              |

#### The cross-language crypto tagger

`EasyTagsPass` grew from a grab-bag of language shortcuts into the single home of the crypto
vocabulary. One dispatch per language emits the three tags:

- **Java/JVM**: identifiers and calls typed into `java.security`, `javax.crypto`, BouncyCastle
  or Apache XML Security are `crypto`; the operation names (`MessageDigest.digest`,
  `Cipher.doFinal`, `Signature.sign`, `KeyGenerator.generateKey`, `KEM.encapsulate`, ...)
  decide `crypto-generate`; algorithm literals (`"AES/GCM/NoPadding"`, `"SHA-256"`,
  `"HmacSHA512/256"`, curve and protocol names) are `crypto-algorithm`.
- **JavaScript/TypeScript**: `node:crypto`, WebCrypto `crypto.subtle` under any name the file
  binds it to, `jsonwebtoken`, `jose`, `bcrypt`/`bcryptjs`/`bcrypt-ts`, `argon2`, `@node-rs/bcrypt`,
  `@node-rs/argon2`, `crypto-js`, `node-forge`, `tweetnacl` and `@noble/*`; an algorithm rides on a
  literal, a constant of the same file or inside the options object, whose lowered property
  assignments are searched too.
- **Python**: `cryptography`, PyCryptodome, `ecdsa`, `nacl`, `OpenSSL`, `hashlib`, `hmac`,
  `secrets`, `jwt`, `jose`, `bcrypt`, `argon2`, `passlib`. Sources come from type recovery, so
  `hashlib.md5(data)` is caught on the call name without a literal anywhere.
- **PHP**: the `openssl_*` and `hash_*` builtins, `md5`/`sha1`/`crypt`/`password_hash`,
  `random_bytes`, `mcrypt_*`, `sodium_crypto_*`, and the Defuse, Firebase JWT and phpseclib
  classes.
- **Ruby**: `OpenSSL` (Cipher, Digest, HMAC, PKey, KDF, PKCS5, Random), `Digest`,
  `SecureRandom`, `JWT`, `BCrypt`, `RbNaCl`, `SCrypt`, `Argon2`.
- **C/C++**: OpenSSL, BoringSSL and LibreSSL (EVP and the raw `AES_`/`SHA2` families),
  libsodium, mbedTLS and PSA Crypto, libgcrypt; a call naming a concrete cipher or digest
  (`EVP_aes_256_gcm()`) is itself a `crypto-algorithm` node.

A node matched by two rules of one tagger carries each tag name once: `tagNode` keeps a
`(nodeId, tagName)` set, and skips a name the node already carries from an earlier pass. So a
call that is both a generate and an algorithm node (`EVP_sha256()`) shows one `crypto-generate`
and one `crypto-algorithm`, never duplicates. Counting tags therefore measures distinct
node/tag pairs, not rule matches.

#### TLS settings written in code

`TlsConfigTags` tags the calls and assignments that set TLS versions, cipher suites or groups
with `crypto-tls-config`. The tag value says what is set: `protocol`, `protocols`,
`min-version`, `max-version`, `cipher-suites`, `cipher-suites-tls13`, `groups`, `options`,
`context-options` (several settings at once, as keyword arguments or an option array),
`context` (the library defaults), `context-use` (a context handed to a client) and
`conf-command` (`SSL_CONF_cmd` with a name the source does not fix). A TLS constant, such as
`ssl.PROTOCOL_TLSv1`, `TlsVersion.TLS_1_0` or `TLS1_VERSION`, carries the same tag with its
name as the value.

A call is matched by its resolved method or type name where the frontend has one. An untyped
receiver is judged by the call that defined it, and, when that is unknown, by the import that
brings the API into the file. JavaScript is not tagged here: cdxgen reads its TLS options from
the source.

#### Who consumes the vocabulary

- The dataflow engine reads `framework-input`/`framework-output` as the default source and sink
  sets, and the `sanitizer*` tags as path filters (`isSanitized`, `doesNotPassThrough`).
- atom's reachables takes `--source-tag`/`--sink-tag` over the whole pool (regex allowed), and
  `--profile appsec` turns the barrier tags into flow filters.
- `--include-crypto` computes the flows from `crypto-algorithm` nodes into `crypto-generate`
  calls; Lesson 6 of the atom docs tabulates the full default lists.

### Real Commands and Code Examples

#### 1. Reading the vocabulary back

```scala
import io.shiftleft.semanticcpg.language.*
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass

val cpg = Cpg.withStorage("/tmp/app.atom")

// every crypto operation and the algorithm that configures it
val operations  = cpg.tag.name("crypto-generate").call.l
val algorithms  = cpg.tag.name("crypto-algorithm").l

// the purls the SBOM attribution layered on the sinks
cpg.tag.name("library-call").call.tag.name("pkg:.*").name.l
```

#### 2. One fixture per language arm

The taggers are pinned by focused tests; each fixture is a handful of lines and asserts exact
tag sets, which makes them the fastest way to learn what a rule covers:
`JsCryptoTagsTests`, `PythonCryptoTagsTests`, `JavaCryptoTagsTests`, `PhpCryptoTagsTests`,
`CCryptoTagsTests` and `RubyCryptoTagsTests` (with the `ruby/crypto.rb` fixture) under the
frontends' test trees.

#### 3. Extending the vocabulary without forking

A tagger that reuses the existing names plugs into every consumer at once. Tag a wrapper with
`code-execution` and reachables reports flows into it under the default sink set; tag a
declassification helper `db-read` and the `appsec` profile treats it as a barrier. New names are
fine too, they just need `--source-tag`/`--sink-tag` (or a profile) to be consumed.

### Summary

The shipped passes give every language the same source, sink, barrier and crypto vocabulary,
with per-language recognizers deciding where the tags land. `tagNode` deduplicates per node and
name, the tests pin each arm with exact tag sets, and consumers (engine, reachables, profiles)
all read the same names.
