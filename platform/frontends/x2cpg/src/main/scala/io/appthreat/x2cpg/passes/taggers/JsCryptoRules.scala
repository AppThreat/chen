package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** Which calls of a JavaScript/TypeScript project are cryptographic operations (`crypto` and
  * `crypto-generate`), and which literals a constant algorithm argument stands for.
  *
  * A library call is told by its full name. WebCrypto is reached through bindings of
  * `crypto.subtle` that full names do not keep apart from `node:crypto`, so those calls are told by
  * the bindings their file makes.
  */
private[taggers] class JsCryptoRules(atom: Cpg):

  import JsCryptoRules.*

  private val assignmentsByFile: Map[String, List[(String, Expression)]] =
      atom.call.nameExact(Operators.assignment).l
          .flatMap(a =>
              for
                target <- a.argumentOption(1).collect { case i: Identifier => i.name }
                value  <- a.argumentOption(2)
              yield (a.method.filename, target, value)
          )
          .groupMap(_._1)(t => (t._2, t._3))

  /** The names each file binds to the WebCrypto object or the `node:crypto` module (`roots`), and
    * to `SubtleCrypto` (`subtle`). A name counts when everything assigned to it in the file is such
    * a binding.
    */
  private case class Bindings(roots: Set[String], subtle: Set[String], assigned: Set[String]):
    def isRoot(expression: String): Boolean =
        roots.contains(expression) ||
            (GlobalCrypto.contains(expression) && !assigned.contains(expression)) ||
            (expression.endsWith(".webcrypto") && isRoot(expression.stripSuffix(".webcrypto")))

    def isSubtle(expression: String): Boolean =
        subtle.contains(expression) ||
            (expression.endsWith(".subtle") && isRoot(expression.stripSuffix(".subtle"))) ||
            RequiredSubtle.matches(expression)

  private val bindings = scala.collection.mutable.HashMap.empty[String, Bindings]

  private def bindingsOf(file: String): Bindings = bindings.getOrElseUpdate(
    file, {
        val byName = assignmentsByFile.getOrElse(file, Nil).groupMap(_._1)(_._2)
        // a temporary of a destructuring stands for what it holds
        def valueOf(e: Expression): String = e match
          case access: Call if access.name == Operators.fieldAccess =>
              val base = access.argument(1) match
                case i: Identifier if i.name.startsWith("_tmp") =>
                    byName.getOrElse(i.name, Nil).headOption.fold(i.name)(valueOf)
                case other => valueOf(other)
              s"$base.${access.argument(2).code}"
          case c: Call if c.name == "require" || c.name == "import" =>
              c.argumentOption(1).fold(c.code)(m => s"require:${unquoted(m.code)}")
          case other => other.code
        val values = byName.map((name, vs) => name -> vs.map(valueOf))
        var result = Bindings(Set.empty, Set.empty, values.keySet)
        // aliases of aliases: each round can only add names
        var changed = true
        while changed do
          def names(accepts: String => Boolean) =
              values.collect { case (name, vs) if vs.forall(accepts) => name }.toSet
          val next = Bindings(
            names(v => CryptoModules.contains(v) || result.isRoot(v) || isModuleWebCrypto(v)),
            names(result.isSubtle),
            values.keySet
          )
          changed = next != result
          result = next
        result
    }
  )

  private def isModuleWebCrypto(value: String): Boolean =
      CryptoModules.exists(m => value == s"$m.webcrypto")

  /** The receiver a member call is written on, `a.b` for `a.b.op(x)`. */
  private def receiverOf(call: Call): Option[String] =
    val callee = call.code.takeWhile(_ != '(').trim.replace("?.", ".")
    Option.when(callee.endsWith(s".${call.name}"))(callee.dropRight(call.name.length + 1))

  /** Whether `name` is a parameter where the node is written, which is not the file's binding. */
  private def shadowed(node: CfgNode, name: String): Boolean =
      Iterator
          .iterate(Option[AstNode](node))(_.flatMap(_.astParentOption))
          .takeWhile(_.isDefined)
          .flatten
          .collect { case m: Method => m }
          .exists(_.parameter.nameExact(name).nonEmpty)

  /** `Some(true)` for a WebCrypto operation that does cryptography, `Some(false)` for one that only
    * handles keys, None for any other call.
    */
  def webCrypto(call: Call): Option[Boolean] =
    val generates = SubtleOps.contains(call.name)
    if !generates && !SubtleKeyOps.contains(call.name) && !RandomOps.contains(call.name) then None
    else
      receiverOf(call).flatMap { receiver =>
        val names = bindingsOf(call.method.filename)
        val is =
            if RandomOps.contains(call.name) then names.isRoot(receiver)
            else names.isSubtle(receiver)
        // a parameter called `crypto` is, by its name, an injected WebCrypto object
        val head = receiver.takeWhile(_ != '.')
        Option.when(is && (GlobalCrypto.contains(head) || !shadowed(call, head)))(
          generates || RandomOps.contains(call.name)
        )
      }

  /** The classes of `jose` each file imports, and the names it binds to the whole package. */
  private lazy val joseImports: Map[String, Set[String]] =
      atom.imports.l
          .flatMap(i =>
              for
                entity <- i.importedEntity if entity == "jose" || entity.startsWith("jose:")
                alias  <- i.importedAs
                file   <- i.call.method.filename.headOption
              yield file -> alias
          )
          .groupMap(_._1)(_._2)
          .map((file, aliases) => file -> aliases.toSet)

  /** `new SignJWT(claims).setProtectedHeader(h).sign(key)`: the builder chains of `jose`, whose
    * full names do not say the package.
    */
  def isJoseBuilder(call: Call): Boolean =
      (call.name == "sign" || call.name == "encrypt") && call.code.startsWith("new ") &&
          JoseBuilder.findPrefixMatchOf(call.code).exists { found =>
            val bound = Option(found.group(1)).getOrElse(found.group(2))
            joseImports.get(call.method.filename).exists(_.contains(bound))
          }

  /** The literal a reference to a constant of the same file stands for: a name assigned once, and
    * that with a literal.
    */
  def constantOf(reference: Identifier): Option[Literal] =
    val file = reference.method.filename
    if shadowed(reference, reference.name) then None
    else
      assignmentsByFile.getOrElse(file, Nil).collect {
          case (name, value) if name == reference.name => value
      } match
        case List(literal: Literal) => Some(literal)
        case _                      => None
end JsCryptoRules

private[taggers] object JsCryptoRules:

  private val GlobalCrypto =
      Set("crypto", "globalThis.crypto", "window.crypto", "self.crypto")

  private val CryptoModules = Set("require:crypto", "require:node:crypto")

  private val RequiredSubtle = "require:(?:node:)?crypto(?:\\.webcrypto)?\\.subtle".r

  private val SubtleOps = Set(
    "encrypt",
    "decrypt",
    "sign",
    "verify",
    "digest",
    "deriveBits",
    "deriveKey",
    "generateKey",
    "wrapKey",
    "unwrapKey",
    "encapsulateKey",
    "encapsulateBits",
    "decapsulateKey",
    "decapsulateBits"
  )

  private val SubtleKeyOps = Set("importKey", "exportKey")

  private val RandomOps = Set("getRandomValues", "randomUUID")

  private val JoseBuilderClasses =
      "(?:SignJWT|EncryptJWT|CompactSign|FlattenedSign|GeneralSign|CompactEncrypt|FlattenedEncrypt|GeneralEncrypt)"

  // group 1: the package namespace (`new jose.SignJWT`), group 2: the class itself
  private val JoseBuilder =
      s"new (?:([A-Za-z_$$][\\w$$]*)\\.$JoseBuilderClasses|($JoseBuilderClasses))\\b".r

  private def unquoted(code: String): String = code.replaceAll("^[\"'`]|[\"'`]$$", "")

  /** Substrings one of which every full name of a crypto library holds. */
  val FullNameLiterals: Seq[String] = Seq(
    "crypto:",
    "crypto-js",
    "jsonwebtoken:",
    "jose:",
    "bcrypt",
    "argon2:",
    "node-forge",
    "tweetnacl",
    "@noble/"
  )

  /** Full names of the calls into crypto libraries, operations or not. */
  val Library = (
    "^(?:(?:node:)?crypto:|jsonwebtoken:|jose:|bcryptjs?:|bcrypt-ts:|argon2:|@node-rs/(?:bcrypt|argon2):|" +
        "crypto-js(?:/[^:]+)?:|node-forge(?:/[^:]+)?:|tweetnacl:|@noble/(?:hashes|curves|ciphers)(?:/[^:]+)?:).*"
  ).r

  // A path segment may be a dummy type (`createCipheriv:<returnValue>:update`,
  // `<member>(subtle):digest`), so the operation on a returned cipher or hash is still a sink.
  private val Path = "(?:[^:]+:)*"

  private val Operations: Seq[String] = Seq(
    s"(?:node:)?crypto:$Path(?:createCipheriv|createDecipheriv|createHash|createHmac|createSign|createVerify|" +
        "pbkdf2|pbkdf2Sync|scrypt|scryptSync|hkdf|hkdfSync|generateKey|generateKeySync|generateKeyPair|generateKeyPairSync|" +
        "diffieHellman|sign|verify|publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt|randomBytes|randomFillSync|" +
        "randomFill|randomInt|randomUUID|getRandomValues|hash|argon2|argon2Sync|encapsulate|decapsulate|" +
        "update|final|digest)",
    s"(?:node:)?crypto:$Path(?:subtle|<member>\\(subtle\\)):(?:encrypt|decrypt|deriveBits|deriveKey|wrapKey|unwrapKey|" +
        "encapsulateKey|encapsulateBits|decapsulateKey|decapsulateBits)",
    s"jsonwebtoken:$Path(?:sign|verify)",
    s"jose:$Path(?:sign|encrypt|decrypt|verify|compactVerify|jwtVerify|generalVerify|flattenedVerify|" +
        "jwtDecrypt|compactDecrypt|flattenedDecrypt|generalDecrypt|generateKeyPair|generateSecret)",
    s"(?:bcryptjs?|bcrypt-ts):$Path(?:hash|hashSync|compare|compareSync|genSalt|genSaltSync)",
    s"argon2:$Path(?:hash|verify)",
    s"@node-rs/bcrypt:$Path(?:hash|hashSync|verify|verifySync|genSalt|genSaltSync)",
    s"@node-rs/argon2:$Path(?:hash|hashSync|hashRaw|hashRawSync|verify|verifySync)",
    // `CryptoJS.AES.encrypt`, `CryptoJS.SHA256`, and the one-operation modules (`crypto-js/sha256`)
    s"crypto-js(?:/[^:]+)?:$Path(?:encrypt|decrypt|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160|" +
        "Hmac(?:MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160)|PBKDF2|EvpKDF|WordArray:random)",
    "crypto-js/(?:md5|sha1|sha224|sha256|sha384|sha512|sha3|ripemd160|hmac-[a-z0-9]+|pbkdf2|evpkdf):[^:]+",
    s"node-forge(?:/[^:]+)?:$Path(?:createCipher|createDecipher|pbkdf2|getBytes|getBytesSync|generateKeyPair|" +
        "sign|verify|encrypt|decrypt)",
    s"node-forge(?:/[^:]+)?:$Path(?:<member>\\((?:md5|sha1|sha256|sha384|sha512|hmac)\\)|md5|sha1|sha256|sha384|sha512|hmac):create",
    s"tweetnacl:$Path(?:box|secretbox|open|after|before|sign|detached|verify|keyPair|fromSecretKey|fromSeed|" +
        "scalarMult|base|hash|randomBytes)",
    s"@noble/hashes(?:/(?!utils)[^:]+)?:$Path(?:sha1|sha224|sha256|sha384|sha512|sha512_224|sha512_256|md5|ripemd160|" +
        "sha3_[0-9]+|keccak_[0-9]+|shake128|shake256|blake2b|blake2s|blake3|hmac|hkdf|extract|expand|pbkdf2|" +
        "pbkdf2Async|scrypt|scryptAsync|argon2(?:id|i|d)(?:Async)?|create|update|digest)",
    s"@noble/curves(?:/(?!utils)[^:]+)?:$Path(?:sign|verify|getPublicKey|getSharedSecret|keygen|" +
        "randomSecretKey|randomPrivateKey)",
    s"@noble/ciphers(?:/(?!utils)[^:]+)?:$Path(?:gcm|gcmsiv|ctr|cbc|ecb|cfb|aeskw|aeskwp|chacha20|xchacha20|" +
        "chacha20poly1305|xchacha20poly1305|salsa20|xsalsa20poly1305|secretbox|encrypt|decrypt|seal|open)"
  )

  val Generate = Operations.mkString("^(?:", "|", ")$").r
end JsCryptoRules
