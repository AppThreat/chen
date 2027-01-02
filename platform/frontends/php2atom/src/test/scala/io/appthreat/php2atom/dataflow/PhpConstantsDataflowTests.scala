package io.appthreat.php2atom.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.{PhpCode2CpgFixture, PhpTestCpg}
import io.shiftleft.semanticcpg.language.*

/** Constants of one name that several files of a project define. */
class PhpConstantsDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):

  private def reaches(files: (String, String)*): Boolean =
    val cpg = files.foldLeft(new PhpTestCpg(runOssDataflow = true)) { case (cpg, (name, code)) =>
        cpg.moreCode(s"<?php\n$code\n", name)
    }
    val sources = cpg.call.code("""\$_GET\[.*""")
    cpg.call.nameExact("system").argument.reachableBy(sources).nonEmpty

  private val calendar = """class Cal {
    |  function form() { return $_GET["q"]; }
    |  function save() { return "ok"; }
    |}""".stripMargin

  private def script(method: String, define: String => String) =
      s"""${define(s"""["a" => ["class" => "Cal", "method" => "$method"]]""")}
         |$$use = ACTIONS[$$_POST["action"]];
         |$$o = new $$use["class"]();
         |$$m = $$use["method"];
         |""".stripMargin

  private val always = (table: String) => s"""define("ACTIONS", $table);"""

  "a constant that is defined in several files" should {

      "have the value of the file that reads it" in {
          reaches(
            "a.php" -> "define('C', $_GET['q']);",
            "b.php" -> "define('C', 'ls'); system(C);"
          ) shouldBe false
          reaches(
            "a.php" -> "define('C', 'ls');",
            "b.php" -> "define('C', $_GET['q']); system(C);"
          ) shouldBe true
          reaches(
            "a.php" -> "const C = 'x';",
            "b.php" -> "define('C', $_GET['q']); function f() { system(C); }"
          ) shouldBe true
      }

      "have the values of all files where none of them reads it" in {
          reaches(
            "a.php" -> "define('C', $_GET['q']);",
            "b.php" -> "define('C', 'ls');",
            "c.php" -> "system(C);"
          ) shouldBe true
      }

      "have the values of the other files too where the definition depends on a condition" in {
          Seq(
            "defined('C') || define('C', 'ls');",
            "defined('C') or define('C', 'ls');",
            "if (!defined('C')) { define('C', 'ls'); }",
            "if (!defined('C')) define('C', 'ls');",
            "function d() { define('C', 'ls'); } d();"
          ).foreach { own =>
              withClue(own)(
                reaches(
                  "a.php" -> "define('C', $_GET['q']);",
                  "b.php" -> s"$own system(C);"
                ) shouldBe true
              )
          }
      }

      "name the methods of its own table of actions" in {
          reaches(
            "cal.php"  -> calendar,
            "ajax.php" -> s"${script("save", always)} system($$o->$$m());",
            "proc.php" -> script("form", always)
          ) shouldBe false
          reaches(
            "cal.php"  -> calendar,
            "ajax.php" -> s"${script("form", always)} system($$o->$$m());",
            "proc.php" -> script("save", always)
          ) shouldBe true
      }
  }
end PhpConstantsDataflowTests
