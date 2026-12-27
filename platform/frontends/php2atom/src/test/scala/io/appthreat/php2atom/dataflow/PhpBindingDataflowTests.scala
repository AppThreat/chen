package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** Flows through `foreach` and `list()`/`[...]` bindings. */
class PhpBindingDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  private def flows(body: String): Int =
    val cpg = code(s"<?php\n$body\n")
    val sources =
        (cpg.call.where(_.tag.nameExact("framework-input")).l ++
            cpg.identifier.where(_.tag.nameExact("framework-input")).l)
    cpg.call.name("system").reachableByFlows(sources.iterator).size

  private val Json = "$a = json_decode($_GET[\"q\"], true); "

  "a foreach binding is followed" in {
      val value = "$a = array(\"x\" => $_GET[\"q\"]); "
      val cases = List(
        value + "foreach ($a as $v) { system($v); }",
        value + "foreach ($a as $k => $v) { system($v); }",
        value + "foreach ($a as &$v) { system($v); }",
        value + "foreach ($a as $k => &$v) { system($v); }",
        Json + "foreach ($a as $k => $v) { system($k); }",
        Json + "foreach ($a as $k => $v) { foreach ($v as $k2 => $v2) { system($v2); } }",
        Json + "foreach ($a as [$x, $y]) { system($y); }",
        Json + "foreach ($a as $k => [$x, $y]) { system($y); }",
        Json + "foreach ($a as [\"id\" => $x, \"cmd\" => $y]) { system($y); }",
        Json + "$o = []; foreach ($a as $v) { $o[] = $v; } system($o[0]);"
      )
      cases.filter(flows(_) == 0) shouldBe Nil
  }

  "a destructuring assignment is followed" in {
      val cases = List(
        "[$a, $b] = explode(\",\", $_GET[\"q\"]); system($b);",
        "list($a, $b) = explode(\",\", $_GET[\"q\"]); system($b);",
        "[, $b] = explode(\",\", $_GET[\"q\"]); system($b);",
        "[$a, [$b, $c]] = json_decode($_GET[\"q\"], true); system($c);",
        "[\"a\" => $x] = json_decode($_GET[\"q\"], true); system($x);",
        "$a = $_GET[\"q\"]; $b = \"x\"; [$a, $b] = [$b, $a]; system($b);"
      )
      cases.filter(flows(_) == 0) shouldBe Nil
  }

  "a binding from values that are not input reports nothing" in {
      val cases = List(
        "$a = array(\"x\" => \"ls\"); $z = $_GET[\"q\"]; foreach ($a as $k => $v) { system($v); }",
        "$z = $_GET[\"q\"]; [$a, $b] = [\"ls\", \"pwd\"]; system($b);",
        "$z = $_GET[\"q\"]; foreach (array(array(\"ls\")) as [$c]) { system($c); }"
      )
      cases.filter(flows(_) != 0) shouldBe Nil
  }
end PhpBindingDataflowTests
