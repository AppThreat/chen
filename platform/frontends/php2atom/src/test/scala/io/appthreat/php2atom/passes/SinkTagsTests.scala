package io.appthreat.php2atom.passes

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.semanticcpg.language.*

/** The sinks EasyTagsPass tags in PHP: built-in functions by name, methods by their `->name`. */
class SinkTagsTests extends PhpCode2CpgFixture():

  private val cpg = code("""<?php
      |$id = $_GET["id"];
      |shell_exec("ping " . $id);
      |$r = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");
      |$stmt = $db->query("SELECT * FROM t WHERE c = " . $id);
      |include($_GET["page"]);
      |echo $id;
      |header("Location: " . $_GET["next"]);
      |$o = unserialize($_COOKIE["state"]);
      |file_get_contents($_GET["path"]);
      |""".stripMargin)
  new EasyTagsPass(cpg).createAndApply()

  private def tagsOf(name: String): Set[String] = cpg.call.nameExact(name).tag.name.toSet

  "PHP sinks" should {
      "be tagged by family" in {
          (tagsOf("shell_exec") should contain).allOf("code-execution", "shell-exec")
          tagsOf("mysqli_query") should contain("sql")
          tagsOf("query") should contain("sql")
          (tagsOf("include") should contain).allOf("code-execution", "file-io")
          tagsOf("echo") should contain("framework-output")
          tagsOf("header") should contain("framework-output")
          tagsOf("unserialize") should contain("unsafe-deserialization")
          tagsOf("file_get_contents") should contain("file-io")
      }
  }

  "functions, methods and classes that a variable names" should {
      val dynamic = code("""<?php
        |$f = $_GET["f"];
        |$f("x");
        |new $f;
        |$o->$f($y);
        |usort($list, $f);
        |usort($list, $_GET["f"]);
        |$known = function ($x) { return $x; };
        |$known($y);
        |usort($list, "strcmp");
        |""".stripMargin)
      new EasyTagsPass(dynamic).createAndApply()

      def lines =
          dynamic.tag.nameExact("reflection").identifier.map(i => i.name -> i.lineNumber.get)
              .toSet

      "be tagged, without what they are given" in {
          lines shouldBe Set("f" -> 3, "f" -> 4, "f" -> 5, "f" -> 6)
      }

      "be tagged at the call when the name is read in place" in {
          dynamic.tag.nameExact("reflection").call.lineNumber.l shouldBe List(7)
      }
  }

  "a call that runs a function named in place" should {
      val named = code("""<?php
        |array_map("system", $_GET);
        |call_user_func_array("\\\\exec", $_GET);
        |array_walk($_GET, system(...));
        |function one($x) { $f = "system"; $f($x); }
        |function two($x, $y) { $f = $y ? "exec" : "passthru"; $f($x); }
        |function three($x, $y) { $f = "system"; if ($y) { $f = $y; } $f($x); }
        |function four($x) { $f = "strlen"; $f($x); }
        |array_map("strlen", $_GET);
        |array_filter($_GET, "trim");
        |""".stripMargin.replace("\\\\", "\\"))
      new EasyTagsPass(named).createAndApply()

      "be tagged as a call of that function" in {
          named.tag.nameExact("code-execution").call.lineNumber.toSet shouldBe
              Set(2, 3, 4, 5, 6)
      }
  }

  "objects that open a file, a URL or XML" should {
      "be tagged at their constructor" in {
          val made = code("""<?php
            |new SplFileObject($a);
            |new SoapClient($a);
            |new SimpleXMLElement($a);
            |new Foo($a);
            |""".stripMargin)
          new EasyTagsPass(made).createAndApply()
          made.call.nameExact("__construct").map(_.tag.name.l).l shouldBe
              List(List("file-io"), List("http-client"), List("xxe"), Nil)
      }
  }
end SinkTagsTests
