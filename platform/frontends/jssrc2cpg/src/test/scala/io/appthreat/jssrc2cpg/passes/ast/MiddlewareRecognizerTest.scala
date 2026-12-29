package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import io.shiftleft.semanticcpg.language.*

/** The `framework-middleware` tag on the packages a server application registers, with the purl of
  * the package on the same node.
  */
class MiddlewareRecognizerTest extends DataFlowCodeToCpgSuite:

  private val manifest =
      """{"name": "app", "dependencies": {"cookie-parser": "1.0.0", "helmet": "1.0.0", "express": "1.0.0", "body-parser": "1.0.0", "express-rate-limit": "1.0.0", "multer": "1.0.0", "errorhandler": "1.0.0", "morgan": "1.0.0", "file-stream-rotator": "1.0.0", "express-ipfilter": "1.0.0", "i18n": "1.0.0", "koa": "1.0.0", "@koa/router": "1.0.0", "koa-helmet": "1.0.0", "fastify": "1.0.0", "@fastify/cors": "1.0.0", "compression": "1.0.0", "vue": "1.0.0", "vue-router": "1.0.0", "i18next": "1.0.0", "chai": "1.0.0", "chai-http": "1.0.0", "@nestjs/core": "1.0.0", "@nestjs/common": "1.0.0", "cors": "1.0.0"}}"""

  private val bom = """{"bomFormat": "CycloneDX", "components": [""" +
      Seq(
        "cookie-parser",
        "helmet",
        "express",
        "body-parser",
        "express-rate-limit",
        "multer",
        "errorhandler",
        "morgan",
        "file-stream-rotator",
        "express-ipfilter",
        "i18n",
        "koa",
        "@koa/router",
        "koa-helmet",
        "fastify",
        "@fastify/cors",
        "compression",
        "vue",
        "vue-router",
        "i18next",
        "chai",
        "chai-http",
        "@nestjs/core",
        "@nestjs/common",
        "cors"
      ).map(n => s"""{"type": "library", "purl": "pkg:npm/${n.replace("@", "%40")}@1.0.0"}""")
          .mkString(", ") + "]}"

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  /** The registrations: the code of each tagged node with the packages its purls name. */
  private def middleware(cpg: Cpg): Map[String, Set[String]] =
      cpg.tag.nameExact("framework-middleware").l.flatMap(_._taggedByIn.collect {
          case n: CfgNode => n
      }).map { n =>
          n.code -> n.tag.name("pkg:npm/.*").name.l
              .map(_.stripPrefix("pkg:npm/").replace("%40", "@").stripSuffix("@1.0.0")).toSet
      }.toMap

  "an Express application" should {
      lazy val cpg = tagged(code(manifest, "package.json").moreCode(bom, "bom.json").moreCode(
        """
          |const express = require('express');
          |const bodyParser = require('body-parser');
          |const helmet = require('helmet');
          |const errorhandler = require('errorhandler');
          |const morgan = require('morgan');
          |const multer = require('multer');
          |const i18n = require('i18n');
          |const compression = require('compression');
          |const { rateLimit } = require('express-rate-limit');
          |const { IpFilter } = require('express-ipfilter');
          |const rotator = require('file-stream-rotator');
          |const security = require('./security');
          |const app = express();
          |const router = express.Router();
          |const upload = multer({ dest: 'x' });
          |const limiter = rateLimit({ max: 1 });
          |const stream = rotator.getStream({ filename: 'access' });
          |app.use(require('cookie-parser')('secret'));
          |app.use(helmet);
          |app.use('/api', bodyParser.json(), limiter);
          |app.use([compression(), security.check()]);
          |app.post('/upload', upload.single('file'), (req, res) => { res.end(); });
          |app.use(errorhandler());
          |app.use(morgan('combined', { stream }));
          |router.use(i18n.init);
          |app.use('/logs', IpFilter(['1.1.1.1']));
          |app.use(security.isAuthorized());
          |app.use(function own(req, res, next) { next(); });
          |app.set('view engine', 'pug');
          |""".stripMargin,
        "server.js"
      ))

      "tag what each registration names, with its package" in {
          middleware(cpg) shouldBe Map(
            "require('cookie-parser')('secret')" -> Set("cookie-parser"),
            "helmet"                             -> Set("helmet"),
            "bodyParser.json()"                  -> Set("body-parser"),
            "limiter"                            -> Set("express-rate-limit"),
            "compression()"                      -> Set("compression"),
            "upload.single('file')"              -> Set("multer"),
            "errorhandler()"                     -> Set("errorhandler"),
            "morgan('combined', { stream })"     -> Set("morgan"),
            "stream"                             -> Set("file-stream-rotator"),
            "i18n.init"                          -> Set("i18n"),
            "IpFilter(['1.1.1.1'])"              -> Set("express-ipfilter")
          )
      }
  }

  "an application passed to a function or kept in another module" should {
      lazy val cpg = tagged(code(manifest, "package.json").moreCode(bom, "bom.json").moreCode(
        """
          |const express = require('express');
          |export const app = express();
          |""".stripMargin,
        "app.js"
      ).moreCode(
        """
          |import { app } from './app';
          |import cors from 'cors';
          |app.use(cors());
          |""".stripMargin,
        "uses.js"
      ).moreCode(
        """
          |const helmet = require('helmet');
          |module.exports = function (app) { app.use(helmet()); };
          |""".stripMargin,
        "setup.js"
      ))

      "tag its registrations" in {
          middleware(cpg) shouldBe Map("cors()" -> Set("cors"), "helmet()" -> Set("helmet"))
      }
  }

  "Koa, Fastify and Nest applications" should {
      lazy val cpg = tagged(code(manifest, "package.json").moreCode(bom, "bom.json").moreCode(
        """
          |import Koa from 'koa';
          |import Router from '@koa/router';
          |import helmet from 'koa-helmet';
          |const app = new Koa();
          |const router = new Router();
          |app.use(helmet()).use(router.routes());
          |""".stripMargin,
        "koa.ts"
      ).moreCode(
        """
          |import fastify from 'fastify';
          |import cors from '@fastify/cors';
          |const server = fastify();
          |server.register(cors, { origin: true });
          |""".stripMargin,
        "fastify.ts"
      ).moreCode(
        """
          |import { NestFactory } from '@nestjs/core';
          |import { MiddlewareConsumer } from '@nestjs/common';
          |import compression from 'compression';
          |import morgan from 'morgan';
          |async function bootstrap() {
          |  const app = await NestFactory.create(AppModule);
          |  app.use(compression());
          |}
          |export class AppModule {
          |  configure(consumer: MiddlewareConsumer) {
          |    consumer.apply(morgan('tiny'), LoggerMiddleware).forRoutes('*');
          |  }
          |}
          |""".stripMargin,
        "main.ts"
      ))

      "tag their registrations" in {
          middleware(cpg) shouldBe Map(
            "helmet()"        -> Set("koa-helmet"),
            "router.routes()" -> Set("@koa/router"),
            "cors"            -> Set("@fastify/cors"),
            "compression()"   -> Set("compression"),
            "morgan('tiny')"  -> Set("morgan")
          )
      }
  }

  "a use method of something that is not a server" should {
      lazy val cpg = tagged(code(manifest, "package.json").moreCode(bom, "bom.json").moreCode(
        """
          |import Vue from 'vue';
          |import { createApp } from 'vue';
          |import VueRouter from 'vue-router';
          |import i18n from 'i18next';
          |import chai from 'chai';
          |import chaiHttp from 'chai-http';
          |const app = createApp({});
          |Vue.use(VueRouter);
          |app.use(VueRouter);
          |i18n.use(chaiHttp);
          |chai.use(chaiHttp);
          |export const plugin = { install(app) { app.use(VueRouter); } };
          |""".stripMargin,
        "ui.js"
      ).moreCode(
        """
          |const express = require('express');
          |express();
          |""".stripMargin,
        "server.js"
      ))

      "tag nothing" in {
          middleware(cpg) shouldBe empty
      }
  }
end MiddlewareRecognizerTest
