package io.appthreat.php2atom.passes

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

class GlobalFunctionPassTests extends PhpCode2CpgFixture():

  private val cpg = code(
    """<?php
      |namespace Acme;
      |use function Other\imported;
      |function own($x) { return $x; }
      |esc_html($a);
      |Own($a);
      |later($a);
      |imported($a);
      |Sub\qualified($a);
      |helper($a);
      |unknown($a);
      |""".stripMargin,
    "main.php"
  ).moreCode("<?php namespace Acme; function later($x) { return $x; }", "later.php")
      .moreCode("<?php function helper($x) { return $x; }", "helper.php")

  private def fullNameOf(name: String): List[String] =
      cpg.call.nameExact(name).methodFullName.l

  "an unqualified call in a namespace" should {
      "name the global function when the namespace has none" in {
          fullNameOf("esc_html") shouldBe List("esc_html")
          fullNameOf("helper") shouldBe List("helper")
      }

      "name the function of the namespace, whichever file it is in and however it is written" in {
          fullNameOf("Own") shouldBe List("Acme\\Own")
          fullNameOf("later") shouldBe List("Acme\\later")
      }

      "keep the namespace of a function that is not known" in {
          fullNameOf("unknown") shouldBe List("Acme\\unknown")
      }
  }

  "a call that names a namespace" should {
      "keep it" in {
          fullNameOf("imported") shouldBe List("Other\\imported")
          cpg.call.code("Sub.*").methodFullName.l.forall(_.contains("Sub\\")) shouldBe true
      }
  }
end GlobalFunctionPassTests
