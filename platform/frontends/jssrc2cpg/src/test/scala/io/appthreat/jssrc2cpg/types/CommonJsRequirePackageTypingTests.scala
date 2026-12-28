package io.appthreat.jssrc2cpg.types

import better.files.File
import io.appthreat.dataflowengineoss.layers.dataflows.{OssDataFlow, OssDataFlowOptions}
import io.appthreat.jssrc2cpg.{Config, JsSrc2Cpg}
import io.appthreat.jssrc2cpg.passes.{
    AbstractPassTest,
    AstCreationPass,
    BuiltinTypesPass,
    ImportsPass,
    JsMetaDataPass,
    TypeNodePass
}
import io.appthreat.jssrc2cpg.utils.AstGenRunner
import io.appthreat.x2cpg.{ValidationMode, X2Cpg}
import io.appthreat.x2cpg.X2Cpg.newEmptyCpg
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.layers.LayerCreatorContext

/** CommonJS callable default requires and declaration-package remapping (AppThreat/chen#359). */
class CommonJsRequirePackageTypingTests extends AbstractPassTest:

  private implicit val schemaValidationMode: ValidationMode = ValidationMode.Enabled

  private val expressSource: String =
      """const express = require("express");
        |
        |const app = express();
        |app.get("/", (req, res) => {
        |  res.send("hello");
        |});
        |app.listen(3000);
        |""".stripMargin

  private def writeExpressTypes(dir: File): Unit =
    val coreDir =
        (dir / "node_modules" / "@types" / "express-serve-static-core").createDirectories()
    (coreDir / "index.d.ts").write(
      """export interface Request { body: any; }
        |export interface Response { send(body?: any): this; status(code: number): this; }
        |export interface Router {
        |  get(path: string, handler: (req: Request, res: Response) => void): this;
        |}
        |export interface Express extends Router {
        |  listen(port: number): void;
        |}
        |""".stripMargin
    )
    val expressDir = (dir / "node_modules" / "@types" / "express").createDirectories()
    (expressDir / "index.d.ts").write(
      """import * as core from "express-serve-static-core";
        |declare function e(): core.Express;
        |declare namespace e {
        |  export var json: () => any;
        |  export function Router(): core.Router;
        |  export interface Express extends core.Express {}
        |  export interface Request extends core.Request {}
        |  export interface Response extends core.Response {}
        |}
        |export = e;
        |""".stripMargin
    )
  end writeExpressTypes

  private def runRecovered(
    source: String,
    withTypings: Boolean,
    disableDummyTypes: Boolean = true,
    iterations: Int = 2,
    extraSetup: File => Unit = _ => ()
  )(f: Cpg => Unit): Unit =
      File.usingTemporaryDirectory("jssrc2cpgCjsExpress") { dir =>
          File.usingTemporaryDirectory("jssrc2cpgCjsExpressOut") { outDir =>
            (dir / "server.js").write(source)
            if withTypings then writeExpressTypes(dir)
            extraSetup(dir)
            val config = fixtureConfig(tsTypes = withTypings)
                .withInputPath(dir.toString)
                .withOutputPath(dir.toString)
                .withDisableDummyTypes(disableDummyTypes)
                .withTypePropagationIterations(iterations)
            val cpg    = newEmptyCpg()
            val result = new AstGenRunner(config).execute(outDir)
            val pass   = new AstCreationPass(cpg, result, config)
            pass.createAndApply()
            new TypeNodePass(pass.allUsedTypes(), cpg).createAndApply()
            new BuiltinTypesPass(cpg).createAndApply()
            new JsMetaDataPass(cpg, "hash", config.inputPath).createAndApply()
            new ImportsPass(cpg).createAndApply()
            X2Cpg.applyDefaultOverlays(cpg)
            new OssDataFlow(new OssDataFlowOptions()).run(new LayerCreatorContext(cpg))
            JsSrc2Cpg.postProcessingPasses(cpg, Option(config)).foreach(_.createAndApply())
            f(cpg)
          }
      }

  "CommonJS callable default require without node_modules" should {
      "resolve express() to express:default and keep express typed as the module" in {
          runRecovered(expressSource, withTypings = false, disableDummyTypes = true) { cpg =>
            val List(expressCall) = cpg.call.nameExact("express").l
            expressCall.methodFullName shouldBe "express:default"

            val List(expressLocal) = cpg.local.nameExact("express").l
            expressLocal.typeFullName shouldBe "express"
          }
      }

      "resolve aliased require calls to <pkg>:default and keep member calls under <pkg>" in {
          val src =
              """const createApp = require("express");
                |const app = createApp();
                |const router = createApp.Router();
                |""".stripMargin
          runRecovered(src, withTypings = false, disableDummyTypes = true) { cpg =>
            val List(createAppCall) = cpg.call.nameExact("createApp").l
            createAppCall.methodFullName shouldBe "express:default"

            val List(routerCall) = cpg.call.nameExact("Router").l
            routerCall.methodFullName shouldBe "express:Router"

            val List(local) = cpg.local.nameExact("createApp").l
            local.typeFullName shouldBe "express"
          }
      }
  }

  "CommonJS requires that are not a package's default export" should {
      "leave relative files, path aliases, destructured members and subpaths alone" in {
          val src =
              """const local = require("./express");
                |const db = require("#lib/db");
                |const { Router } = require("express");
                |const fp = require("lodash/fp");
                |local();
                |db();
                |Router();
                |fp();
                |""".stripMargin
          runRecovered(src, withTypings = false) { cpg =>
              cpg.call.nameExact("local", "db", "Router", "fp").methodFullName.l
                  .filter(_.endsWith(":default")) shouldBe empty
          }
      }

      "not force the package type on a binding that is assigned again" in {
          val src =
              """let e = require("express");
                |e = require("./mock");
                |e();
                |""".stripMargin
          runRecovered(src, withTypings = false) { cpg =>
              cpg.local.nameExact("e").typeFullName.l should not contain "express"
          }
      }
  }

  "CommonJS callable default require with @types/express" should {
      "name express(), app, req, res and their methods after the express package" in {
          runRecovered(expressSource, withTypings = true, disableDummyTypes = true) { cpg =>
            val List(expressCall) = cpg.call.nameExact("express").l
            expressCall.methodFullName shouldBe "express:default"

            val List(expressLocal) = cpg.local.nameExact("express").l
            expressLocal.typeFullName shouldBe "express"
            (expressLocal.typeFullName should not).include("Express")

            val List(appLocal) = cpg.local.nameExact("app").l
            appLocal.typeFullName shouldBe "express:Express"
            appLocal.dynamicTypeHintFullName should contain("express-serve-static-core:Express")

            val List(getCall) = cpg.call.nameExact("get").l
            getCall.methodFullName shouldBe "express:Express:get"

            val List(listenCall) = cpg.call.nameExact("listen").l
            listenCall.methodFullName shouldBe "express:Express:listen"

            val List(resParam) = cpg.parameter.nameExact("res").l
            resParam.typeFullName shouldBe "express:Response"
            resParam.dynamicTypeHintFullName should contain("express-serve-static-core:Response")

            val List(sendCall) = cpg.call.nameExact("send").l
            sendCall.methodFullName shouldBe "express:Response:send"
          }
      }

      "keep the express names of handler parameters when recovery runs one iteration" in {
          val src =
              """const express = require("express");
                |
                |const app = express();
                |const router = express.Router();
                |app.get("/", (req, res) => {
                |  res.send(req.body);
                |});
                |router.get("/r", (request, response) => {
                |  response.send(request.body);
                |});
                |app.listen(3000);
                |""".stripMargin
          runRecovered(src, withTypings = true, iterations = 1) { cpg =>
            def parameter(name: String) =
              val List(p) = cpg.parameter.nameExact(name).l
              (p.typeFullName, p.dynamicTypeHintFullName)

            for (name, tpe) <- List(
                "req"      -> "Request",
                "res"      -> "Response",
                "request"  -> "Request",
                "response" -> "Response"
              )
            do
              val (typeFullName, hints) = parameter(name)
              typeFullName shouldBe s"express:$tpe"
              // the declared name stays beside it
              hints should contain(s"express-serve-static-core:$tpe")
            cpg.local.nameExact("app").typeFullName.l shouldBe List("express:Express")
            cpg.local.nameExact("router").typeFullName.l shouldBe List("express:Router")
          }
      }

      "remap call return types from native typespans as well as variable typemaps" in {
          File.usingTemporaryDirectory("jssrc2cpgCjsExpressNative") { dir =>
              File.usingTemporaryDirectory("jssrc2cpgCjsExpressNativeOut") { outDir =>
                (dir / "server.js").write(expressSource)
                val genConfig = Config(tsTypes = false)
                    .withInputPath(dir.toString)
                    .withOutputPath(dir.toString)
                new AstGenRunner(genConfig).execute(outDir)
                // Write the exact .typemap and .typespans shapes parsa emits with @types/express
                (outDir / "server.js.typemap").write(
                  """{"6":"typeof express","43":"import(\"express-serve-static-core\").Express","49":"import(\"express-serve-static-core\").Express","74":"import(\"express-serve-static-core\").Request","79":"import(\"express-serve-static-core\").Response"}"""
                )
                (outDir / "server.js.typespans").write(
                  """{"6:13":"typeof express","6:34":"typeof express","43:46":"import(\"express-serve-static-core\").Express","43:58":"import(\"express-serve-static-core\").Express","49:56":"typeof express","49:58":"import(\"express-serve-static-core\").Express","60:63":"import(\"express-serve-static-core\").Express","74:77":"import(\"express-serve-static-core\").Request","79:82":"import(\"express-serve-static-core\").Response","91:94":"import(\"express-serve-static-core\").Response","114:117":"import(\"express-serve-static-core\").Express"}"""
                )
                (outDir / "astgen_manifest.jsonl").write(
                  """{"kind":"types","engine":"native"}""" + "\n"
                )
                val config = Config(tsTypes = true)
                    .withInputPath(dir.toString)
                    .withOutputPath(dir.toString)
                    .withAstGenOutDir(outDir.toString)
                    .withDisableDummyTypes(true)
                val cpg    = newEmptyCpg()
                val result = new AstGenRunner(config).execute(outDir)
                val pass   = new AstCreationPass(cpg, result, config)
                pass.createAndApply()
                new TypeNodePass(pass.allUsedTypes(), cpg).createAndApply()
                new BuiltinTypesPass(cpg).createAndApply()
                new JsMetaDataPass(cpg, "hash", config.inputPath).createAndApply()
                new ImportsPass(cpg).createAndApply()
                X2Cpg.applyDefaultOverlays(cpg)
                new OssDataFlow(new OssDataFlowOptions()).run(new LayerCreatorContext(cpg))
                JsSrc2Cpg.postProcessingPasses(cpg, Option(config)).foreach(_.createAndApply())

                val List(expressCall) = cpg.call.nameExact("express").l
                expressCall.methodFullName shouldBe "express:default"
                expressCall.typeFullName shouldBe "express:Express"

                val List(expressLocal) = cpg.local.nameExact("express").l
                expressLocal.typeFullName shouldBe "express"

                val List(appLocal) = cpg.local.nameExact("app").l
                appLocal.typeFullName shouldBe "express:Express"
                appLocal.dynamicTypeHintFullName should contain("express-serve-static-core:Express")

                cpg.call.nameExact("get").methodFullName.l shouldBe List("express:Express:get")
                cpg.call.nameExact("listen").methodFullName.l shouldBe List(
                  "express:Express:listen"
                )
                cpg.call.nameExact("send").methodFullName.l shouldBe List("express:Response:send")
              }
          }
      }

      "keep the remap when a member call shares its name with another required package" in {
          // `send` is also a package here; `res.status(200).send()` is a call on the response,
          // not on that binding, so express stays the only runtime package for the declarations.
          val src =
              """const express = require("express");
                |const send = require("send");
                |const app = express();
                |app.get("/", (req, res) => {
                |  res.status(200).send("hello");
                |});
                |""".stripMargin
          runRecovered(src, withTypings = true) { cpg =>
            cpg.local.nameExact("app").typeFullName.l shouldBe List("express:Express")
            cpg.parameter.nameExact("res").typeFullName.l shouldBe List("express:Response")
          }
      }

      "not remap a package that is directly imported in the project" in {
          val src =
              """const express = require("express");
                |const app = express();
                |app.listen(3000);
                |""".stripMargin
          runRecovered(
            src,
            withTypings = true,
            disableDummyTypes = true,
            extraSetup = dir =>
                (dir / "other.js").write("const core = require(\"express-serve-static-core\");\n")
          ) { cpg =>
            val List(appLocal) = cpg.local.nameExact("app").l
            appLocal.typeFullName shouldBe "express-serve-static-core:Express"
            val List(listenCall) = cpg.call.nameExact("listen").l
            listenCall.methodFullName shouldBe "express-serve-static-core:Express:listen"
          }
      }
  }
end CommonJsRequirePackageTypingTests
