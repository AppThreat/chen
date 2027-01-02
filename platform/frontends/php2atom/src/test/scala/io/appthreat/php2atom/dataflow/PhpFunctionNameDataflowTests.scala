package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** Flows that end at the name of the function or method that PHP code runs. */
class PhpFunctionNameDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  "a function that the request names in part" should {
      def ends(body: String): List[String] =
        val cpg = code(s"<?php\n$body")
        new EasyTagsPass(cpg).createAndApply()
        cpg.all.collectAll[Expression].where(_.tag.nameExact("reflection"))
            .reachableByFlows(cpg.call.where(_.tag.nameExact("framework-input")))
            .map(_.elements.last.code).l.distinct

      "be a sink where it is written as an object and a method" in {
          ends(
            """class Core { private $m = "index";
              |  function __construct() {
              |    $this->m = $_GET["m"];
              |    call_user_func_array([$this, $this->m], []);
              |  }
              |  function index() {} }""".stripMargin
          ) shouldBe List("$this->m")
          ends("""function t() { $m = $_GET["m"]; call_user_func(["A", $m]); }""") shouldBe
              List("$m")
      }

      "be a sink where a function of the project may run as well" in {
          ends("""function k() {} function t($c) { $f = $c ? "k" : $_GET["m"]; $f(); }""") shouldBe
              List("$f")
          ends(
            """class A { function run() {} }
              |function t($c) { $m = $c ? "run" : $_GET["m"]; $o = new A; $o->$m(); }""".stripMargin
          )
              .shouldBe(List("$m"))
      }

      "be no sink where only functions of the project run" in {
          ends("""function k($x) {} function t($c) { $f = "k"; $f($_GET["q"]); }""") shouldBe Nil
      }
  }
end PhpFunctionNameDataflowTests
