package io.appthreat.php2atom.querying

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

class DestructuringTests extends PhpCode2CpgFixture:

  private def assignments(source: String): List[String] =
      code(s"<?php\n$source\n").call.nameExact("<operator>.assignment").code.l

  "list() and [] assignments bind each target from a temporary" in {
      assignments("[$a, $b] = $x;") shouldBe List(
        "$list_tmp0 = $x",
        "$a = $list_tmp0[0]",
        "$b = $list_tmp0[1]"
      )
      assignments("list(, $b) = $x;") shouldBe List("$list_tmp0 = $x", "$b = $list_tmp0[1]")
      assignments("[\"a\" => $x, \"b\" => $o->p] = $y;") shouldBe List(
        "$list_tmp0 = $y",
        "$x = $list_tmp0[\"a\"]",
        "$o->p = $list_tmp0[\"b\"]"
      )
      assignments("[&$a] = $x;") shouldBe List("$list_tmp0 = $x", "$a = &$list_tmp0[0]")
  }

  "nested patterns are taken apart through a temporary each" in {
      assignments("[$a, [$b]] = $x;") shouldBe List(
        "$list_tmp0 = $x",
        "$a = $list_tmp0[0]",
        "$list_tmp1 = $list_tmp0[1]",
        "$b = $list_tmp1[0]"
      )
  }

  "a foreach binds its key and its value pattern, before the loop and in its update" in {
      val cpg = code("<?php\nforeach ($xs as $k => [$a, \"b\" => $b]) {}\n")
      cpg.controlStructure.code.l shouldBe List("foreach ($xs as $k => [$a, \"b\" => $b])")
      val bindings = cpg.call.nameExact("<operator>.assignment").code.l
      bindings.count(_ == "$k = $iter_tmp0->key()") shouldBe 2
      bindings.count(_ == "$list_tmp1 = $iter_tmp0->current()") shouldBe 2
      bindings.count(_ == "$a = $list_tmp1[0]") shouldBe 2
      bindings.count(_ == "$b = $list_tmp1[\"b\"]") shouldBe 2
      cpg.call.methodFullName("Iterator\\..*").tag.name("callsites-synthetic").size shouldBe 5
  }
end DestructuringTests
