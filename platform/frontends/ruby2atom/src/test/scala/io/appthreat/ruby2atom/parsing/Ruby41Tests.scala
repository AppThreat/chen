package io.appthreat.ruby2atom.parsing

import io.appthreat.ruby2atom.datastructures.RubyProgramSummaryBuilder
import io.appthreat.ruby2atom.testfixtures.{Ruby2AtomFixture, RubyCode2CpgFixture}
import io.appthreat.x2cpg.passes.taggers.EasyTagsPass
import io.shiftleft.codepropertygraph.generated.ControlStructureTypes
import io.shiftleft.semanticcpg.language.*

/** Ruby 4.1 syntax and core additions (`resources/ruby/ruby41.rb`). */
class Ruby41Tests extends RubyCode2CpgFixture:

  private lazy val cpg =
    val built = fixtureWithoutUnknowns("ruby41")
    new EasyTagsPass(built).createAndApply()
    built

  private def parametersOf(method: String): List[(String, Int)] =
      cpg.method.nameExact(method).parameter.l.sortBy(_.index).map(p => p.name -> p.index)

  "`&nil` adds no parameter" should {
      "to a method, a singleton method or a constructor" in {
          parametersOf("run") shouldBe List("self" -> 0, "a" -> 1)
          parametersOf("build") shouldBe
              List("self" -> 0, "a" -> 1, "b" -> 2, "rest" -> 3, "c" -> 4, "opts" -> 5)
          cpg.method.fullNameExact("ruby41.rb:<main>.Worker.initialize").parameter.name.l shouldBe
              List("self")
          parametersOf("strict") shouldBe List("self" -> 0, "a" -> 1, "**nil" -> 2)
      }

      "to a lambda or a block" in {
          val lambdas = cpg.method.name("<lambda>.*").l
          lambdas.map(_.parameter.name.l).filter(_.contains("n")) shouldBe List(List("self", "n"))
          lambdas.map(_.parameter.name.l).filter(_.contains("item")) shouldBe
              List(List("self", "item"))
      }

      "to a method that yields, where the yield raises with its arguments evaluated" in {
          parametersOf("reject_yield") shouldBe List("self" -> 0, "a" -> 1)
          parametersOf("nested_reject") shouldBe List("self" -> 0, "a" -> 1)
          val throws = cpg.controlStructure
              .controlStructureTypeExact(ControlStructureTypes.THROW)
              .code("yield .*")
              .l
          throws.map(_.code).sorted shouldBe List("yield a", "yield x")
          throws.flatMap(_.astChildren.code.l).sorted shouldBe List("a", "x")
          // the block that yields has its own parameter and no block parameter
          cpg.method.name("<lambda>.*").parameter.name.l.filter(
            _.startsWith("<proc")
          ) shouldBe empty
          cpg.method.nameExact("reject_yield", "nested_reject").ast.isCall
              .nameExact("call") shouldBe empty
      }

      "while a method without it still gets the block parameter its yield calls" in {
          val params = parametersOf("yields")
          params.map(_._2) shouldBe List(0, 1, 2)
          params.last._1 should startWith("<proc-param-")
      }
  }

  "a trailing comma in the parameters changes nothing" in {
      parametersOf("trailing") shouldBe List("self" -> 0, "a" -> 1, "b" -> 2)
  }

  "autoload and autoload_relative" should {
      "import the path in their second argument" in {
          cpg.imports.importedEntity.l.sorted shouldBe
              List("formatter", "parser", "tools/lexer")
          cpg.imports.call.name.l.sorted shouldBe
              List("autoload", "autoload_relative", "autoload_relative")
      }

      "keep both arguments on the call" in {
          cpg.call.nameExact("autoload").argument.l.map(a => a.argumentIndex -> a.code) shouldBe
              List(1 -> ":Lexer", 2 -> "\"tools/lexer\"")
      }

      "not make a module that only nests look like it has content of its own" in {
          val parsed  = Ruby2AtomFixture.parse("ruby41")
          val summary = RubyProgramSummaryBuilder.build(parsed)
          summary.defines("Loader") shouldBe true
          summary.definesWithContent("Loader") shouldBe false
      }
  }

  "Ruby 4.1 core additions" should {
      "resolve the new core class" in {
          cpg.typeRef.typeFullName.l should contain("__core.AbstractMethodError")
      }

      "tag `Dir.scan` as file access" in {
          cpg.call.nameExact("scan").tag.name.l should contain("file-io")
      }

      "tag key encapsulation and HPKE as cryptographic operations" in {
          cpg.call.nameExact("seal").tag.name.l should contain("crypto-generate")
          cpg.call.nameExact("decapsulate").tag.name.l should contain("crypto-generate")
          // without parentheses the call is lowered as a field access
          cpg.call.codeExact("rsa.encapsulate").tag.name.l should contain("crypto-generate")
      }
  }
end Ruby41Tests
