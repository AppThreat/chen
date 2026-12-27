package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** Flows into methods reached through PHP's method resolution. */
class PhpMethodResolutionDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  private def flows(body: String): Int =
    val cpg     = code(s"<?php\n$body\n")
    val sources = cpg.call.where(_.tag.nameExact("framework-input")).l
    cpg.call.name("system").reachableByFlows(sources.iterator).size

  private val In  = "$_GET[\"q\"]"
  private val Run = "function run($v) { system($v); }"

  "a call PHP resolves is followed" in {
      val cases = List(
        s"class C { $Run function go() { $$this->run($In); } }",
        s"class C { $Run function go() { self::run($In); } }",
        s"class C { $Run function go() { static::run($In); } }",
        s"class C { static $Run function go() { static::run($In); } }",
        s"class C { static $Run function go() { $$this->run($In); } }",
        s"class C { function runIt($$v) { system($$v); } function go() { $$this->runit($In); } }",
        s"class P { $Run } class C extends P { function go() { parent::run($In); } }",
        s"class P { static $Run } class C extends P { static function go() { parent::run($In); } }",
        s"class G { $Run } class P extends G {} class C extends P { function go() { parent::run($In); } }",
        s"class P { $Run } class C extends P {} $$o = new C(); $$o->run($In);",
        s"class P { $Run } class C extends P { function go() { $$this->run($In); } }",
        s"class P { static $Run } class C extends P { function go() { self::run($In); } }",
        s"class P { static $Run } class C extends P {} C::run($In);",
        s"trait T { $Run } class C { use T; } $$o = new C(); $$o->run($In);",
        s"trait T { $Run } class C { use T; function go() { $$this->run($In); } }",
        s"trait T { static $Run } class C { use T; } C::run($In);",
        s"trait T { $Run } class C { use T { run as exe; } function go() { $$this->exe($In); } }",
        s"trait T { function go() { $$this->run($In); } } class C { use T; $Run }",
        s"abstract class P { abstract function run($$v); function go() { $$this->run($In); } } class C extends P { $Run }",
        s"interface I { function run($$v); } class C implements I { $Run } function f(I $$o) { $$o->run($In); }",
        s"class P { function __construct($$v) { system($$v); } } class C extends P {} new C($In);",
        s"class P { function __construct($$v) { system($$v); } } class C extends P { function __construct() { parent::__construct($In); } }",
        s"class C { $Run function go() { $$f = function() { $$this->run($In); }; $$f(); } }",
        s"class C { $Run function go() { $$f = fn() => $$this->run($In); $$f(); } }",
        s"$$o = new class { $Run function go() { $$this->run($In); } }; $$o->go();",
        s"enum E { case A; $Run function go() { $$this->run($In); } }",
        s"class C { function a() { return $$this; } $Run } $$o = new C(); $$o->a()->run($In);",
        s"namespace A\\B; class P { $Run } class C extends P { function go() { $$this->run($In); } }",
        s"namespace A; class P { $Run } class C extends P { function go() { parent::run($In); } }",
        s"class C { function get() { return $In; } function go() { system($$this->get()); } }",
        s"class P { $Run } class C extends p {} $$o = new c(); $$o->RUN($In);",
        s"class P { $Run } class C extends P {} (new C())->run($In);",
        s"class P { $Run } class C extends P { function go() { $$this?->run($In); } }",
        s"class P { $Run } class C extends P {} class D { private C $$c; function go() { $$this->c->run($In); } }",
        s"trait A { $Run } trait B { use A; } class C { use B; function go() { $$this->run($In); } }",
        s"class C { function a(): static { return clone $$this; } $Run } $$o = new C(); $$o->a()->run($In);",
        s"namespace Lib; class P { $Run } namespace App; use Lib\\P as Base; class C extends Base { function go() { $$this->run($In); } }"
      )
      cases.filter(flows(_) == 0) shouldBe Nil
  }

  "a method PHP does not run is not followed" in {
      val quiet = "function run($v) { echo 1; }"
      val cases = List(
        s"class P { $Run } class C extends P { $quiet } $$o = new C(); $$o->run($In);",
        s"class P { $Run } class C extends P { $quiet } class D extends C { function go() { parent::run($In); } }",
        s"class P { $quiet } class C extends P { $Run } $$o = new P(); $$o->run($In);",
        s"trait T { $Run } class C { use T; $quiet } $$o = new C(); $$o->run($In);",
        s"trait T { $Run } class P { $quiet } class C extends P {} class D { use T; } $$o = new C(); $$o->run($In);",
        s"trait A { $quiet } trait B { $Run } class C { use A, B { A::run insteadof B; } } $$o = new C(); $$o->run($In);",
        s"class P { private $quiet function go() { $$this->run($In); } } class C extends P { $Run }",
        s"class P { private $Run } class C extends P { function go() { $$this->run($In); } }",
        s"class A { $Run } class B { $quiet function go() { $$this->run($In); } }"
      )
      cases.filter(flows(_) != 0) shouldBe Nil
  }

  "input that a method hands on to a second one, which stores it, is followed" in {
      val set   = "public $r; function set($v) { $this->r = $v; }"
      val build = "public $r; function __construct($v) { $this->r = $v; }"
      val cases = List(
        s"class C { $set function __construct($$v) { $$this->set($$v); } } $$o = new C($In); system($$o->r);",
        s"class C { $set function __construct($$v) { $$this->set($$v); } function get() { return $$this->r; } } $$o = new C($In); system($$o->get());",
        s"class C { $set function wrap($$v) { $$this->set($$v); } } $$o = new C(); $$o->wrap($In); system($$o->r);",
        s"class C { $set function wrap($$v) { $$this->set($$v); } function go() { $$this->wrap($In); system($$this->r); } }",
        s"class C { public $$l = []; function __construct($$v) { $$this->add($$v); } function add($$v) { $$this->l[] = $$v; } } $$o = new C($In); system($$o->l[0]);",
        s"class C { $build } function make($$v) { return new C($$v); } $$o = make($In); system($$o->r);",
        s"class C { $build } function make($$v) { $$c = new C($$v); return $$c; } $$o = make($In); system($$o->r);",
        s"function put(&$$x, $$v) { $$x = $$v; } function wrap(&$$y, $$v) { put($$y, $$v); } $$o = 1; wrap($$o, $In); system($$o);"
      )
      cases.filter(flows(_) == 0) shouldBe Nil
  }

  "input that no method stores is not found in the object" in {
      val set = "public $r; function set($v) { $this->r = 1; }"
      val cases = List(
        s"class C { $set } $$o = new C(); $$o->set($In); system($$o->r);",
        s"class C { $set function wrap($$v) { $$this->set($$v); } } $$o = new C(); $$o->wrap($In); system($$o->r);",
        s"class C { $set function wrap($$v) { if ($$v) { $$this->wrap($$v); } $$this->set($$v); } } $$o = new C(); $$o->wrap($In); system($$o->r);"
      )
      cases.filter(flows(_) != 0) shouldBe Nil
  }
end PhpMethodResolutionDataflowTests
