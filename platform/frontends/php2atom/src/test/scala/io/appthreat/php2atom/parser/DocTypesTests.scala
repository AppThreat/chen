package io.appthreat.php2atom.parser

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** Classes that only a doc comment names. */
class DocTypesTests extends PhpCode2CpgFixture:

  private val cpg = code("""<?php
      |namespace App\\Cart;
      |
      |use Lib\\Db\\Finder;
      |use Lib\\Mail as Post;
      |
      |class Cart {
      |  /** @var Finder */
      |  private $finder;
      |  /** @var Line|null the last one */
      |  private $line;
      |  /** @var \\Lib\\Clock */
      |  private $clock;
      |  /** @var Line[] */
      |  private $lines;
      |  /** @var Line|Finder */
      |  private $either;
      |  /** @var Line */
      |  private array $declared;
      |
      |  /**
      |   * @param Post\\Sender $sender
      |   * @param T $any
      |   * @param Line $typed
      |   * @param Line ...$rest
      |   * @return Line
      |   */
      |  function add($sender, $any, int $typed, $undocumented, ...$rest) {}
      |}
      |""".stripMargin.replace("\\\\", "\\"))

  private def member(name: String): String = cpg.member.nameExact(name).typeFullName.head

  private def parameter(name: String): String =
      cpg.method.nameExact("add").parameter.nameExact(name).typeFullName.head

  "a property" should {
      "have the class of its doc comment" in {
          member("finder") shouldBe "Lib\\Db\\Finder"
          member("line") shouldBe "App\\Cart\\Line"
          member("clock") shouldBe "Lib\\Clock"
      }

      "keep its own type where the comment names no single class" in {
          Seq("lines", "either").map(member).distinct shouldBe Seq("ANY")
      }

      "keep the type that it declares" in {
          member("declared") shouldBe "array"
      }
  }

  "a function" should {
      "have the classes of its doc comment" in {
          parameter("sender") shouldBe "Lib\\Mail\\Sender"
          cpg.method.nameExact("add").methodReturn.typeFullName.head shouldBe "App\\Cart\\Line"
      }

      "keep the other types as they are" in {
          Seq("any", "undocumented").map(parameter).distinct shouldBe Seq("ANY")
          parameter("typed") shouldBe "int"
          parameter("rest") should not be "App\\Cart\\Line"
      }
  }
end DocTypesTests
