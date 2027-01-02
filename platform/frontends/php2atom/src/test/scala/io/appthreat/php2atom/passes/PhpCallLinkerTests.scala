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

  "a call in one of many copies of a program reaches the classes of its own copy" in {
      val copies = PhpCallLinker.MaxTargets + 5
      val body = """<?php
        |class P { function run() {} }
        |class C extends P { function run() {} }
        |function go(P $p) { $p->run(1); }
        |""".stripMargin
      val cpg = (2 to copies).foldLeft(code(body, "part1/shop.php")) { (all, i) =>
          all.moreCode(body, s"part$i/shop.php")
      }

      val calls = cpg.call.codeExact("$p->run(1)").l
      calls.size shouldBe copies
      calls.foreach { call =>
          call.callee.map(m => m.fullName -> m.filename).l.sorted shouldBe
              List("C->run" -> call.file.name.head, "P->run" -> call.file.name.head)
      }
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

  /** The classes whose `run` the call to it at the end of `program` reaches. */
  private def reached(program: String): List[String] =
    val classes = "class A { function run() {} } class B { function run() {} } " +
        "class C { function run() {} } "
    val cpg = code(s"<?php\n$classes\n$program\n")
    cpg.call.name("run").code(".*7\\)").callee.isExternal(false).fullName.l.sorted
        .map(_.stripSuffix("->run"))

  "a factory gives an object of the class it is called with" in {
      val make = "function make($c) { return new $c(); } make('B'); make('C')->run(1);"

      reached(s"$make make('A')->run(7);") shouldBe List("A")
      reached(s"$make $$o = make('A'); $$o->run(7);") shouldBe List("A")
      reached(s"$make make(c: 'A')->run(7);") shouldBe List("A")
      reached(s"$make make(A::class)->run(7);") shouldBe List("A")
      reached(s"$make const N = 'A'; make(N)->run(7);") shouldBe List("A")
      reached(s"$make define('N', 'A'); make(N)->run(7);") shouldBe List("A")
      reached(s"$make class K { const N = 'A'; } make(K::N)->run(7);") shouldBe List("A")
      reached(
        s"$make class K { const N = 'A'; } class L extends K {} make(L::N)->run(7);"
      ) shouldBe List("A")
      reached(s"$make function f($$x) { return make($$x); } f('B'); f('A')->run(7);") shouldBe
          List("A")
  }

  "a factory that may be called with one of several classes gives any of them" in {
      val make = "function make($c) { return new $c(); } make('C');"

      reached(s"$make make($$x ? 'A' : 'B')->run(7);") shouldBe List("A", "B")
      reached(s"$make $$n = 'A'; if ($$x) { $$n = 'B'; } make($$n)->run(7);") shouldBe
          List("A", "B")
      reached(
        s"$make if ($$x) { $$o = make('A'); } else { $$o = make('B'); } $$o->run(7);"
      ) shouldBe List("A", "B")
  }

  "a factory called with a name that is not known gives what any call makes" in {
      val make = "function make($c = 'A') { return new $c(); } make('A'); make('B');"

      reached(s"$make make($$_GET['c'])->run(7);") shouldBe List("A", "B")
      reached(s"$make make(...$$x)->run(7);") shouldBe List("A", "B")
      reached(s"$make make()->run(7);") shouldBe List("A", "B")
      reached(s"$make make($$x ? 'A' : $$_GET['c'])->run(7);") shouldBe List("A", "B")
  }

  "a factory that looks its class up gives the class of the key" in {
      val map = "function make($k) { $m = ['a' => 'A', 'b' => 'B']; $c = $m[$k]; return new $c(); }"

      reached(s"$map make('b'); make('a')->run(7);") shouldBe List("A")
      reached(s"$map make('b'); make($$_GET['k'])->run(7);") shouldBe List("A", "B")
      reached(s"$map make('other')->run(7);") shouldBe List("A", "B")
      reached(
        "function make($k) { switch ($k) { case 'a': return new A(); default: return new B(); } }" +
            " make('a')->run(7);"
      ) shouldBe List("A", "B")
      reached(
        "function make($k) { $c = \"{$k}\"; return new $c(); } make('B'); make('A')->run(7);"
      ) shouldBe List("A")
  }

  "a filter on the name of the class adds the classes its handlers return" in {
      val make = "function make($c) { $f = apply_filters('cls', $c); if (class_exists($f)) " +
          "{ $c = $f; } return new $c(); } make('C');"

      reached(s"$make make('A')->run(7);") shouldBe List("A")
      reached(
        s"$make function h($$c) { return 'B'; } add_filter('cls', 'h'); make('A')->run(7);"
      ) shouldBe List("A", "B")
      reached(
        s"$make function h($$c) { return $$c; } add_filter('cls', 'h'); make('A')->run(7);"
      ) shouldBe List("A")
      reached(
        s"$make function h($$c) { return get_option('c'); } add_filter('cls', 'h'); " +
            "make('A')->run(7);"
      ) shouldBe List("A", "C")
  }

  "a static factory gives an object of the class it is called on" in {
      val base = "abstract class P { static function make() { return new static(); } " +
          "static function named() { $c = static::class; return new $c(); } " +
          "function me() { return $this; } function run() {} } " +
          "class X extends P { function run() {} static function up() { return parent::make(); } } " +
          "class Y extends P { function run() {} }"

      reached(s"$base X::make()->run(7);") shouldBe List("X")
      reached(s"$base X::named()->run(7);") shouldBe List("X")
      reached(s"$base X::up()->run(7);") shouldBe List("X")
      reached(s"$base X::make()->me()->run(7);") shouldBe List("X")
      reached(s"$base $$o = $$x ? X::make() : Y::make(); $$o->run(7);") shouldBe List("X", "Y")
      reached(s"$base P::named()->run(7);") shouldBe List("X", "Y")
      reached(
        s"$base class F { static function of($$c): P { return new $$c(); } } F::of('Y'); " +
            "F::of('X')->run(7);"
      ) shouldBe List("X")
      reached(
        s"$base class F { static function of($$c): P { return new $$c(); } } F::of('Y'); " +
            "F::of($_GET['c'])->run(7);"
      ) shouldBe List("X", "Y")
  }

  "a trait's factory gives an object of the class that uses it" in {
      reached(
        "trait T { static function make() { return new static(); } } " +
            "class X { use T; function run() {} } class Y { use T; function run() {} } " +
            "X::make()->run(7);"
      ) shouldBe List("X")
  }

  "the method of an abstract class is reached when a subclass inherits it" in {
      val base = "abstract class P { function run() {} } class X extends P { function run() {} } "

      reached(s"$base function f(P $$p) { $$p->run(7); }") shouldBe List("X")
      reached(s"$base class Y extends P {} function f(P $$p) { $$p->run(7); }") shouldBe
          List("P", "X")
      reached(
        s"$base abstract class Q extends P { function run() {} } class Z extends Q {} " +
            "function f(P $p) { $p->run(7); }"
      ) shouldBe List("Q", "X")
      reached("abstract class P { function run() {} } function f(P $p) { $p->run(7); }") shouldBe
          List("P")
      reached(
        "abstract class P { private function run() {} function go() { $this->run(7); } } " +
            "class X extends P {}"
      ) shouldBe List("P")
      reached(
        "interface I { function run(); } abstract class P implements I { function run() {} } " +
            "class X extends P {} class Y implements I { function run() {} } " +
            "function f(I $i) { $i->run(7); }"
      ) shouldBe List("P", "Y")
  }

  "a foreach over an object does not run its __call" in {
      val cpg = code("<?php\nclass M { function __call($n, $a) {} }\n" +
          "class I implements Iterator { function current(): mixed { return 1; } }\n" +
          "function m() { return new M(); }\nforeach (m() as $a) {}\nforeach (new I() as $b) {}\n")
      def steps(line: Int) =
          cpg.call.name("current").filter(_.lineNumber.contains(line)).callee
              .isExternal(false).fullName.toSet

      steps(5) shouldBe Set.empty
      steps(6) shouldBe Set("I->current")
  }

  "a function that only tests for a class says what its argument may be" in {
      val error = "class E { function run() {} } class O { function run() {} } " +
          "function is_e($t) { $r = ($t instanceof E); if ($r) { log_it($t); } return $r; } "

      reached(s"$error $$x = lib(); if (is_e($$x)) { $$x->run(7); }") shouldBe List("E")
      // the other object may be all that was found, but not all there is
      reached(
        s"$error function f() { if (lib()) { return new O; } return lib(); } " +
            "$x = f(); if (is_e($x)) { $x->run(7); }"
      ) shouldBe List("E", "O")
      reached(s"$error $$x = new O; if (is_e($$x)) { $$x->run(7); }") shouldBe List("O")
      reached(
        "class E { function run() {} } function is_e($t) { return $t instanceof E; } " +
            "$x = lib(); if (!is_e($x)) { return; } $x->run(7);"
      ) shouldBe List("E")
  }

  "a function that tests for more than a class says nothing of its argument" in {
      val classes = "class E { function run() {} } class O { function run() {} } "

      List(
        "return $t instanceof E || $t->ok();",
        "if ($t instanceof E) { return true; } return $t->ok();",
        "$t = lib(); return $t instanceof E;"
      ).foreach { body =>
          withClue(body) {
              reached(s"$classes function is_e($$t) { $body } $$x = lib(); " +
                  "if (is_e($x)) { $x->run(7); }") shouldBe Nil
          }
      }
  }

  "an object that a `new` names is kept among more values than are looked at" in {
      val many  = (1 to 40).map(i => s"class C$i {} ").mkString
      val made  = (1 to 40).map(i => s"if ($$n == $i) { return lib$i(); } ").mkString
      val typed = (1 to 40).map(i => s"function lib$i(): C$i { return other(); } ").mkString
      reached(
        s"$many $typed class E { function run() {} } function f($$n) { $made } " +
            "class H { public $e; function go($n) { $this->e = f($n); $this->e = new E; " +
            "$this->e->run(7); } }"
      ) shouldBe List("E")
  }
end PhpCallLinkerTests
