package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import io.shiftleft.semanticcpg.language.*

/** Which reads of the request superglobals are sources, and that flows follow them. */
class PhpRequestInputDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  private val FrameworkInput = "framework-input"

  private def inputs(cpg: Cpg): List[CfgNode] =
      (cpg.call.where(_.tag.nameExact(FrameworkInput)).l ++
          cpg.identifier.where(_.tag.nameExact(FrameworkInput)).l)

  private def flows(cpg: Cpg): Int =
      cpg.call.name("system").reachableByFlows(inputs(cpg).iterator).size

  private def php(body: String) = code(s"<?php\n$body\n")

  "a superglobal used as a whole, partly, by reference or through $GLOBALS is followed" in {
      val cases = List(
        "$a = $_POST; system($a[\"q\"]);",
        "function f($p) { system($p[\"q\"]); } f($_POST);",
        "$a = wp_unslash($_POST); system($a[\"q\"]);",
        "$a = array_merge($_GET, $_POST); system($a[\"q\"]);",
        "$a = array_map(\"trim\", $_POST); system($a[\"q\"]);",
        "$a = &$_POST; system($a[\"q\"]);",
        "function f() { return $_POST; } $a = f(); system($a[\"q\"]);",
        "function f() { $a = $_POST; system($a[\"q\"]); }",
        "$f = function() { $a = $_POST; system($a[\"q\"]); };",
        "$a = isset($x) ? $_POST : $_GET; system($a[\"q\"]);",
        "foreach ($_POST as $v) { system($v); }",
        "foreach ($_POST as $k => $v) { system($k); }",
        "system(implode(\" \", $_GET));",
        "$f = $_FILES; system($f[\"u\"]);",
        "system(\"x \" . $_FILES[\"u\"][\"name\"]);",
        "system($_FILES[\"u\"][\"type\"]);",
        "system($GLOBALS[\"_GET\"][\"q\"]);",
        "system($_GET[\"u\"][\"name\"]);",
        "system($_SESSION[\"q\"]);",
        "$a = $GLOBALS[\"_POST\"]; system($a[\"q\"]);",
        "$s = $_SERVER; system($s[\"HTTP_USER_AGENT\"]);",
        "$_GET = array_map(\"trim\", $_GET); system($_GET[\"q\"]);",
        "if ($x) { $_POST = []; } system($_POST[\"q\"]);"
      )
      cases.filter(c => flows(php(c)) == 0) shouldBe Nil
  }

  "a use that carries no request value is not a source" in {
      val cases = List(
        "$n = count($_POST); system(\"seq \" . $n);",
        "$n = sizeof($_GET[\"a\"]); system(\"seq \" . $n);",
        "$x = isset($_GET[\"q\"]); system($x);",
        "$x = empty($_POST); system($x);",
        "$x = array_key_exists(\"q\", $_GET); system($x);",
        "unset($_GET[\"q\"]); system(\"ls\");",
        "$_GET[\"q\"] = \"ls\"; system(\"ls\");",
        "$s = $_SERVER; system($s[\"DOCUMENT_ROOT\"]);",
        "$s = $_SERVER; $s = array(); system($s[\"HTTP_HOST\"]);",
        "system($_SERVER[\"DOCUMENT_ROOT\"]);",
        "system($_FILES[\"u\"][\"tmp_name\"]);",
        "system($_ENV[\"PATH\"]);",
        "$_GET = []; $a = $_GET; system($a[\"q\"]);",
        "$_POST = array(\"q\" => \"ls\"); $a = $_POST; system($a[\"q\"]);",
        "function f() { $_REQUEST = []; system($_REQUEST[\"q\"]); }"
      )
      cases.filter(c => flows(php(c)) != 0) shouldBe Nil
  }

  "writes and tests of a superglobal carry no framework-input tag" in {
      val cpg = php("""
        |$_GET = array();
        |$_POST["a"] = "x";
        |$_POST["a"]["b"] = "x";
        |$_REQUEST[] = "x";
        |unset($_COOKIE["a"], $_GET);
        |$n = count($_FILES);
        |$y = isset($_COOKIE["a"]["b"]);
        |""".stripMargin)

      inputs(cpg).map(_.code) shouldBe Nil
  }
end PhpRequestInputDataflowTests
