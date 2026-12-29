package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.semanticcpg.language.*

/** Which reads of a field the bridge between the methods of a class makes sources. */
class MemberTaintBridgeTest extends DataFlowCodeToCpgSuite:

  /** The calls of `exec` whose argument is a source, by the method they are written in. */
  private def bridged(methods: String): Set[String] =
    // every method of the class takes the request of a route
    val calls = """(?m)^\s*(\w+)\(req\)""".r.findAllMatchIn(methods.stripMargin)
        .map(m => s"a.${m.group(1)}(req);").mkString(" ")
    val cpg = code(
      s"""
      |import { exec } from 'node:child_process';
      |import express from 'express';
      |const app = express();
      |class A {
      |${methods.stripMargin}
      |}
      |app.get('/a', (req, res) => { const a = new A(); $calls });
      |""".stripMargin,
      "server.js"
    )
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg.call.nameExact("exec")
        .filter(_.argument(1).tag.name.l.contains("framework-input"))
        .argument(1).code.l.toSet
  end bridged

  "a field read in a closure" should {
      "keep the source through arrows and bound functions" in {
          bridged("""
          |  arrow(req) { this.a = req.query.a; setTimeout(() => exec(this.a)); }
          |  bound(req) { this.b = req.query.a; setTimeout(function () { exec(this.b); }.bind(this)); }
          |  each(req) { this.c = req.query.a; [1].forEach(function () { exec(this.c); }, this); }
          |""".stripMargin) shouldBe Set("this.a", "this.b", "this.c")
      }

      "not be a source in a function that has its own this" in {
          bridged("""
          |  timer(req) { this.a = req.query.a; setTimeout(function () { exec(this.a); }); }
          |  later(req) { this.b = req.query.a; load().then(function () { setTimeout(() => exec(this.b)); }); }
          |""".stripMargin) shouldBe empty
      }

      "not be a source in any function handed to a call without this" in {
          bridged("""
          |  on(req) { this.a = req.query.a; emitter.on('x', function () { exec(this.a); }); }
          |""".stripMargin) shouldBe empty
      }

      "stay a source in a stored function, and in a class inside a wrapper function" in {
          bridged("""
          |  keep(req) { this.a = req.query.a; this.go = function () { exec(this.a); }; }
          |  pass(req) { this.b = req.query.a; emitter.on('x', function () { exec(this.b); }, this); }
          |""".stripMargin) shouldBe Set("this.a", "this.b")
          val wrapped = code(
            """
            |import { exec } from 'node:child_process';
            |import express from 'express';
            |const app = express();
            |define(function () {
            |  class B {
            |    store(req) { this.c = req.query.a; }
            |    use() { exec(this.c); }
            |  }
            |  app.get('/b', (req, res) => { const b = new B(); b.store(req); b.use(); });
            |});
            |""".stripMargin,
            "wrapped.js"
          )
          new EasyTagsPass(wrapped).createAndApply()
          new ChennaiTagsPass(wrapped).createAndApply()
          wrapped.call.nameExact("exec").argument(1).tag.name.l should contain("framework-input")
      }

      "not be a source after the writing method has replaced it with a constant" in {
          bridged("""
          |  run(req) { this.a = req.query.a; this.a = 'ls'; setTimeout(() => exec(this.a)); }
          |""".stripMargin) shouldBe empty
      }

      "not be a source in the writing method after the replacement" in {
          bridged("""
          |  run(req) { this.a = req.query.a; this.a = 'ls'; exec(this.a); }
          |""".stripMargin) shouldBe empty
      }

      "stay a source where a return or a throw can skip the replacement" in {
          bridged("""
          |  early(req) { this.a = req.query.a; if (req.x) return; this.a = 'ls'; }
          |  use() { setTimeout(() => exec(this.a)); }
          |  tried(req) {
          |    try { this.b = req.query.a; check(); this.b = 'ls'; } catch (e) { exec(this.b); }
          |  }
          |""".stripMargin) shouldBe Set("this.a", "this.b")
      }

      "stay a source where the replacement can be skipped or comes too late" in {
          bridged("""
          |  branch(req) { this.a = req.query.a; if (req.x) { this.a = 'ls'; } setTimeout(() => exec(this.a)); }
          |  late(req) { this.b = req.query.a; setTimeout(() => exec(this.b)); this.b = 'ls'; }
          |""".stripMargin) shouldBe Set("this.a", "this.b")
      }

      "stay a source where another method writes it too" in {
          bridged("""
          |  run(req) { this.a = req.query.a; this.a = 'ls'; setTimeout(() => exec(this.a)); }
          |  set(req) { this.a = req.query.a; }
          |""".stripMargin) shouldBe Set("this.a")
      }
  }
end MemberTaintBridgeTest
