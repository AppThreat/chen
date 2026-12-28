package io.appthreat.jssrc2cpg.passes

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** Imports that name a project file the way Node ESM and TypeScript's NodeNext write it, and calls
  * through the namespace of an imported project module.
  */
class EsmImportResolutionTests extends DataFlowCodeToCpgSuite:

  private val Protect = "export function protect(d) { return d; }"

  private def callees(cpg: Cpg, name: String): List[String] =
      cpg.call.nameExact(name).methodFullName.l

  private def project(main: String, files: (String, String)*): Cpg =
    val (firstName, firstCode) = files.head
    files.tail.foldLeft(code(firstCode, firstName)) { case (cpg, (name, text)) =>
        cpg.moreCode(text, name)
    }.moreCode(main, "src/index.ts")

  "a specifier with a JavaScript extension" should {
      for
        (written, file) <- List(
          ("./lib/enc.js", "src/lib/enc.ts"),
          ("./lib/enc.js", "src/lib/enc.tsx"),
          ("./lib/enc.jsx", "src/lib/enc.tsx"),
          ("./lib/enc.mjs", "src/lib/enc.mts"),
          ("./lib/enc.cjs", "src/lib/enc.cts"),
          ("./lib/index.js", "src/lib/index.ts"),
          ("./lib", "src/lib/index.ts")
        )
      do
        s"name $file when written $written" in {
            val cpg = project(
              s"""import { protect } from '$written';
                 |export function run(x) { return protect(x); }""".stripMargin,
              file -> Protect
            )
            callees(cpg, "protect") shouldBe List(s"$file::program:protect")
        }

      "resolve a require" in {
          val cpg = project(
            """const { protect } = require('./lib/enc.js');
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/enc.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.ts::program:protect")
      }

      "resolve a dynamic import" in {
          val cpg = project(
            """export async function run(x) {
              |  const { protect } = await import('./lib/enc.js');
              |  return protect(x);
              |}""".stripMargin,
            "src/lib/enc.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.ts::program:protect")
      }

      "resolve a named re-export" in {
          val cpg = project(
            """import { protect } from './barrel.js';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/enc.ts" -> Protect,
            "src/barrel.ts"  -> "export { protect } from './lib/enc.js';"
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.ts::program:protect")
      }

      "resolve a star re-export" in {
          val cpg = project(
            """import { protect } from './barrel.js';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/enc.ts" -> Protect,
            "src/barrel.ts"  -> "export * from './lib/enc.js';"
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.ts::program:protect")
      }

      "resolve a dynamic import kept whole" in {
          val cpg = project(
            """export async function run(x) {
              |  const m = await import('./lib/enc.js');
              |  return m.protect(x);
              |}""".stripMargin,
            "src/lib/enc.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.ts::program:protect")
      }

      "stay external when no project file has the name" in {
          val cpg = project(
            """import { protect } from './lib/gone.js';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/enc.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("lib/gone.js:protect")
      }

      "not be captured by a package named like a project file" in {
          val cpg = project(
            """import { protect } from 'enc.js';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/enc.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("enc.js:protect")
      }

      "prefer the file of the written name" in {
          val cpg = project(
            """import { protect } from './lib/enc.js';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/enc.ts" -> Protect,
            "src/lib/enc.js" -> Protect
          )
          callees(cpg, "protect") shouldBe List("src/lib/enc.js::program:protect")
      }

      "not take a file whose name only starts like the specifier" in {
          val cpg = project(
            """import { protect } from './lib/enc';
              |export function run(x) { return protect(x); }""".stripMargin,
            "src/lib/encode.ts" -> Protect
          )
          callees(cpg, "protect") shouldBe List("lib/enc:protect")
      }
  }

  "a call on the namespace of a project module" should {
      val Hash = "export const fingerprint = (v) => v;\nexport function mac(v) { return v; }"
      for specifier <- List("./lib/hash", "./lib/hash.js") do
        s"reach the module's methods for $specifier" in {
            val cpg = project(
              s"""import * as h from '$specifier';
                 |export function run(x) { return [h.fingerprint(x), h.mac(x)]; }""".stripMargin,
              "src/lib/hash.ts" -> Hash
            )
            callees(cpg, "mac") shouldBe List("src/lib/hash.ts::program:mac")
            callees(cpg, "fingerprint").head should startWith("src/lib/hash.ts::program:")
        }

      "reach them through a require" in {
          val cpg = project(
            """const h = require('./lib/hash.js');
              |export function run(x) { return h.mac(x); }""".stripMargin,
            "src/lib/hash.ts" -> Hash
          )
          callees(cpg, "mac") shouldBe List("src/lib/hash.ts::program:mac")
      }

      "reach a member of a default exported object" in {
          val cpg = project(
            """import h from './lib/hash.js';
              |export function run(x) { return h.mac(x); }""".stripMargin,
            "src/lib/hash.ts" -> "export default { mac(v) { return v; } };"
          )
          callees(cpg, "mac").head should startWith("src/lib/hash.ts::program:")
      }

      "reach a member of a default exported object held in a local" in {
          val cpg = project(
            """import h from './lib/hash';
              |export function run(x) { return h.mac(x); }""".stripMargin,
            "src/lib/hash.ts" -> "const api = { mac: (v) => v };\nexport default api;"
          )
          callees(cpg, "mac").head should startWith("src/lib/hash.ts::program:")
      }

      "stay external for a package" in {
          val cpg = project(
            """import * as h from 'hash';
              |export function run(x) { return h.mac(x); }""".stripMargin,
            "src/hash.ts" -> Hash
          )
          callees(cpg, "mac") shouldBe List("hash:h:mac")
      }
  }
end EsmImportResolutionTests
