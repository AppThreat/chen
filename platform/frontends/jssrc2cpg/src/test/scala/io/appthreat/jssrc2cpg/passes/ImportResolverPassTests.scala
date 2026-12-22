package io.appthreat.jssrc2cpg.passes

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.shiftleft.semanticcpg.language.*

class ImportResolverPassTests extends DataFlowCodeToCpgSuite:

  "a require of an expression with a quote in it" should {
      "keep its import and the rest of the file in the graph" in {
          val cpg = code(
            """
          |const a = "lo";
          |const b = "dash";
          |let m;
          |m = require(a + "-" + b);
          |function used(v) { return v; }
          |""".stripMargin
          )

          cpg.imports.importedEntity.l shouldBe List("""a + "-" + b""")
          cpg.method.nameExact("used").size shouldBe 1
      }
  }

  "a local import with a query in its specifier" should {
      "keep the ESM import and the rest of the file in the graph" in {
          val cpg = code(
            """
          |import url from "./logo.svg?url";
          |function used(v) { return v; }
          |used(url);
          |""".stripMargin
          )

          cpg.imports.importedEntity.l shouldBe List("./logo.svg?url:url")
          cpg.method.nameExact("used").size shouldBe 1
      }

      "keep the require's imports and the rest of the file in the graph" in {
          val cpg = code(
            """
          |const url = require("./logo.svg?url");
          |function used(v) { return v; }
          |used(url);
          |""".stripMargin
          )

          cpg.imports.importedEntity.l shouldBe List("./logo.svg?url", "./logo.svg?url")
          cpg.method.nameExact("used").size shouldBe 1
      }
  }

  "a query-suffixed import of a project file" should {
      "resolve the ESM import to the file the query selects from" in {
          val cpg = code(
            """
          |export function loadData() { return 1; }
          |""".stripMargin,
            "src/lib/data.js"
          ).moreCode(
            """
          |import { loadData } from "../lib/data.js?raw";
          |export function page() { return loadData(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("loadData").l
          call.methodFullName should include("src/lib/data.js")
      }

      "resolve a require with a query to its file" in {
          val cpg = code(
            """
          |export function loadData() { return 1; }
          |""".stripMargin,
            "src/lib/data.js"
          ).moreCode(
            """
          |const { loadData } = require("../lib/data.js?raw");
          |export function page() { return loadData(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("loadData").l
          call.methodFullName should include("src/lib/data.js")
      }

      "resolve past a fragment" in {
          val cpg = code(
            """
          |export function loadData() { return 1; }
          |""".stripMargin,
            "src/lib/data.js"
          ).moreCode(
            """
          |import { loadData } from "../lib/data.js#load";
          |export function page() { return loadData(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("loadData").l
          call.methodFullName should include("src/lib/data.js")
      }

      "resolve a $lib alias that carries a query" in {
          val cpg = code(
            """
          |export function loadData() { return 1; }
          |""".stripMargin,
            "src/lib/data.js"
          ).moreCode(
            """
          |import { loadData } from "$lib/data.js?raw";
          |export function page() { return loadData(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("loadData").l
          call.methodFullName should include("src/lib/data.js")
      }
  }

  "a package imports subpath" should {
      "resolve through the package's own imports field, query included" in {
          // a leading `#` names a subpath of the package, so a query suffix after it must not
          // read as a fragment and empty the path (atom#446)
          val cpg = code(
            """{ "name": "docs-app", "imports": { "#lib/*": "./src/lib/*.js" } }""",
            "package.json"
          ).moreCode(
            """
          |export function getDb() { return {}; }
          |""".stripMargin,
            "src/lib/db.js"
          ).moreCode(
            """
          |import { getDb } from '#lib/db?raw';
          |export function handler() { return getDb(); }
          |""".stripMargin,
            "src/routes/+server.js"
          )

          val List(call) = cpg.call.nameExact("getDb").l
          call.methodFullName should include("src/lib/db.js")
      }
  }

  "an import whose module path cannot be a filesystem path" should {
      "leave the pass working for the file's other imports" in {
          // `?` and friends are rejected by the Windows filesystem: building a path for them
          // used to throw InvalidPathException and fail the whole analysis (atom#446)
          val cpg = code(
            """
          |export function util() { return 1; }
          |""".stripMargin,
            "src/lib/util.js"
          ).moreCode(
            """
          |import styles from "../styles.css?<query>";
          |import { util } from "../lib/util.js";
          |export function page() { return styles.x + util(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("util").l
          call.methodFullName should include("src/lib/util.js")
      }

      "leave the pass working when no filesystem accepts the module path" in {
          // a NUL byte is rejected by every filesystem, so this takes the same fallback the
          // Windows-invalid specifiers take: the import stays unresolved, the pass goes on
          val cpg = code(
            """
          |export function util() { return 1; }
          |""".stripMargin,
            "src/lib/util.js"
          ).moreCode(
            """
          |import missing from "../li\x00b/missing.js";
          |import { util } from "../lib/util.js";
          |export function page() { return missing.x + util(); }
          |""".stripMargin,
            "src/routes/page.js"
          )

          val List(call) = cpg.call.nameExact("util").l
          call.methodFullName should include("src/lib/util.js")
      }
  }

  "a specifier with commas" should {
      "leave the types of the project recovered" in {
          val cpg = code(
            """
          |import url from './logo.png?w=400,800';
          |export function logo() { return url; }
          |""".stripMargin,
            "src/logo.js"
          ).moreCode(
            """
          |import { Foo } from 'pkg';
          |const f = new Foo();
          |f.bar();
          |""".stripMargin,
            "src/foo.js"
          )

          cpg.call.nameExact("bar").methodFullName.l shouldBe List("pkg:Foo:bar")
      }
  }
end ImportResolverPassTests
