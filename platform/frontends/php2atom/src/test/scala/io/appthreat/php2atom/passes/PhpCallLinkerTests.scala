package io.appthreat.php2atom.passes

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.appthreat.x2cpg.passes.callgraph.PhpCallLinker
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.PhpCallbacks

class PhpCallLinkerTests extends PhpCode2CpgFixture:

  private def targets(cpg: Cpg, callCode: String): List[String] =
      cpg.call.codeExact(callCode).callee.fullName.l.sorted

  "static:: and $this-> reach overrides, self:: and parent:: do not" in {
      val cpg = code("""<?php
        |class P { function run() {} }
        |class C extends P {
        |  function run() {}
        |  function go() { $this->run(1); static::run(2); self::run(3); parent::run(4); }
        |}
        |class D extends C { function run() {} }
        |""".stripMargin)

      targets(cpg, "$this->run(1)") shouldBe List("C->run", "D->run")
      targets(cpg, "static::run(2)") shouldBe List("C->run", "D->run")
      targets(cpg, "self::run(3)") shouldBe List("C->run")
      targets(cpg, "parent::run(4)") shouldBe List("P->run")
  }

  "a declared receiver reaches the overrides, a new one only its class" in {
      val cpg = code("""<?php
        |class P { function run() {} }
        |class C extends P { function run() {} }
        |function f(P $p) { $p->run(1); $o = new P(); $o->run(2); }
        |""".stripMargin)

      targets(cpg, "$p->run(1)") shouldBe List("C->run", "P->run")
      targets(cpg, "$o->run(2)") shouldBe List("P->run")
  }

  "a method the project does not declare keeps its stub, and the call keeps its name" in {
      val cpg = code("""<?php
        |class P extends \Vendor\Base { function go() { $this->loadHtml(1); $this->run(2); }
        |  function run() {} }
        |""".stripMargin)

      def external = cpg.call.codeExact("$this->loadHtml(1)")
      external.methodFullName.l shouldBe List("<unresolvedNamespace>\\$this->loadHtml")
      external.callee.isExternal.l shouldBe List(true)
      def own = cpg.call.codeExact("$this->run(2)")
      own.methodFullName.l shouldBe List("<unresolvedNamespace>\\$this->run")
      own.callee.fullName.l shouldBe List("P->run")
  }

  "a library class's method overridden in a subclass keeps the stub beside the override" in {
      val cpg = code("""<?php
        |class P extends \Vendor\Base { function go() { $this->load(1); } }
        |class C extends P { function load() {} }
        |""".stripMargin)

      targets(cpg, "$this->load(1)") shouldBe
          List("<unresolvedNamespace>\\$this->load", "C->load")
  }

  "trait precedence, aliases and visibility decide the method" in {
      val cpg = code("""<?php
        |trait A { function run() {} }
        |trait B { function run() {} }
        |class C {
        |  use A, B { A::run insteadof B; B::run as other; }
        |  function go() { $this->run(1); $this->Other(2); }
        |}
        |""".stripMargin)

      targets(cpg, "$this->run(1)") shouldBe List("A->run")
      targets(cpg, "$this->Other(2)") shouldBe List("B->run")
  }

  "one call reaches at most the capped number of methods" in {
      val subclasses =
          (1 to PhpCallLinker.MaxTargets + 5).map(i => s"class C$i extends P { function run() {} }")
      val cpg = code(
        s"<?php\nclass P { function run() {} function go() { $$this->run(1); } }\n${subclasses.mkString("\n")}\n"
      )

      targets(cpg, "$this->run(1)") shouldBe List("P->run")
  }

  "no call has two edges to one method" in {
      val cpg = code("""<?php
        |class P { static function run() {} function go() { self::run(1); $this->run(2); P::run(3); } }
        |""".stripMargin)

      cpg.call.name("run").l.foreach { call =>
        val callees = call.callee.id.l
        callees shouldBe callees.distinct
        callees.size shouldBe 1
      }
  }

  "a call that calls back reaches the functions it may be given" in {
      val cpg = code("""<?php
        |function a($v) {} function b($v) {} function c($v) {}
        |function run($f) { call_user_func($f, 1); }
        |run("a"); run("b");
        |add_filter("hook", "c"); apply_filters("hook", 2);
        |""".stripMargin)

      targets(cpg, "call_user_func($f,1)") shouldBe List("a", "b", "call_user_func")
      targets(cpg, "apply_filters(\"hook\",2)") shouldBe List("apply_filters", "c")
      cpg.call.where(_.tag.nameExact(PhpCallbacks.UnknownCallbackTag)).code.l shouldBe Nil
  }

  "a call that may also call back a function outside the project is tagged" in {
      val cpg = code("""<?php
        |function a($v) {}
        |function run($f) { call_user_func($f, 1); }
        |run("a"); run("urlencode");
        |add_filter("hook", "a"); add_filter("hook", "trim"); apply_filters("hook", 2);
        |array_map("a", $x);
        |""".stripMargin)

      cpg.call.where(_.tag.nameExact(PhpCallbacks.UnknownCallbackTag)).name.l.sorted shouldBe
          List("apply_filters", "call_user_func")
  }

  "a hook reaches only its own functions when WordPress itself is in the project" in {
      val cpg = code("""<?php
        |class WP_Hook { function add_filter($hook, $f) { $this->callbacks[$hook][] = $f; } }
        |function add_filter($hook, $f) { global $all; $all[$hook] = new WP_Hook(); $all[$hook]->add_filter($hook, $f); }
        |function add_action($hook, $f) { return add_filter($hook, $f); }
        |function apply_filters($hook, $v) { return $v; }
        |function a($v) {} function b($v) {} function c($v) {}
        |add_filter("one", "a"); add_action("two", "b"); add_action("three", "c");
        |apply_filters("one", 1); apply_filters("two", 2);
        |""".stripMargin)

      targets(cpg, "apply_filters(\"one\",1)") shouldBe List("a", "apply_filters")
      targets(cpg, "apply_filters(\"two\",2)") shouldBe List("apply_filters", "b")
  }

  "a hook reaches a function that a wrapper named like WordPress's own registers" in {
      val cpg = code("""<?php
        |class Loader { function add_action($hook, $component, $method) { add_action($hook, [$component, $method]); } }
        |class Swapped { function add_filter($f, $hook) { add_filter($hook, $f); } }
        |class Job { function run($v) {} }
        |function a($v) {}
        |$loader = new Loader(); $loader->add_action("init", new Job(), "run");
        |$swapped = new Swapped(); $swapped->add_filter("a", "title");
        |do_action("init", 1); apply_filters("title", 2);
        |""".stripMargin)

      targets(cpg, "do_action(\"init\",1)") should contain("Job->run")
      targets(cpg, "apply_filters(\"title\",2)") should contain("a")
  }
end PhpCallLinkerTests
