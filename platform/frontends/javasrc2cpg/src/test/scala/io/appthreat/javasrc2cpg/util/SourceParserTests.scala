package io.appthreat.javasrc2cpg.util

import com.github.javaparser.{ParseResult, ParserConfiguration}
import com.github.javaparser.ast.CompilationUnit
import io.appthreat.x2cpg.parse.ParseReporter
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.Files

class SourceParserTests extends AnyWordSpec with Matchers:

  "the roots to analyse" should {
      "be the original sources where delombok could not run" in {
          // atom's native image has no class path to fork delombok with
          SourceParser.analysisAndTypesDirs("/src", "", None, hasLombokDependency = true) shouldBe
              ("/src", "/src")
          SourceParser.analysisAndTypesDirs("/src", "", Some("run-delombok"), false) shouldBe
              ("/src", "/src")
          SourceParser.analysisAndTypesDirs("/src", "", Some("types-only"), false) shouldBe
              ("/src", "/src")
      }
      "follow the delombok mode where it ran" in {
          SourceParser.analysisAndTypesDirs("/src", "/d", None, hasLombokDependency = true) shouldBe
              ("/d", "/d")
          SourceParser.analysisAndTypesDirs("/src", "/d", None, false) shouldBe ("/src", "/src")
          SourceParser.analysisAndTypesDirs("/src", "/d", Some("no-delombok"), true) shouldBe
              ("/src", "/src")
          SourceParser.analysisAndTypesDirs("/src", "/d", Some("types-only"), true) shouldBe
              ("/src", "/d")
          SourceParser.analysisAndTypesDirs("/src", "/d", Some("run-delombok"), false) shouldBe
              ("/d", "/d")
      }
  }

  "SourceParser.parse" should {
      "treat LinkageError from JavaParser as an unparsed file on both analysis and types paths" in {
          val dir = Files.createTempDirectory("sourceparser-linkage")
          Files.writeString(dir.resolve("S.java"), "public record S(int a) { public S {} }\n")
          val parser = new SourceParser(dir, dir, dir):
            override protected[util] def runJavaParser(
              javaParserConfig: ParserConfiguration,
              text: String
            ): ParseResult[CompilationUnit] =
                throw new NoSuchFieldError("modifiers")

          System.setProperty("chen.parse.report", "unused")
          ParseReporter.reset()
          try
            parser.parseTypesFile("S.java") shouldBe None
            ParseReporter.records shouldBe empty

            parser.parseAnalysisFile("S.java") shouldBe None
            ParseReporter.records should have size 1
            ParseReporter.records.head.file shouldBe "S.java"
            ParseReporter.records.head.outcome shouldBe "unparsed"
            ParseReporter.records.head.stage shouldBe "parse"
            ParseReporter.records.head.message shouldBe "NoSuchFieldError: modifiers"
          finally
            System.clearProperty("chen.parse.report")
            ParseReporter.reset()
      }
  }
end SourceParserTests
