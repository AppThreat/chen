package io.appthreat.x2cpg.passes.frontend

import io.appthreat.x2cpg.passes.frontend.ImportsPass.ResolvedImport
import io.appthreat.x2cpg.passes.frontend.ImportsPass.ResolvedImport.*
import io.appthreat.x2cpg.passes.frontend.ImportsPass.*
import io.appthreat.x2cpg.passes.taggers.js.JsModules
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.NewTag
import io.shiftleft.codepropertygraph.generated.nodes.Tag
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.Paths

/** What the passes read from import specifiers and from the tags that record resolved imports. */
class ImportSpecifierHandlingTests extends AnyWordSpec with Matchers:

  private val paths = List(
    "."              -> "",
    ".."             -> "..",
    "..."            -> "...",
    ""               -> "",
    "./a//b/"        -> "a/b",
    "a/../b"         -> "b",
    "./a/.."         -> "",
    "./.."           -> "..",
    "../.."          -> "../..",
    "../../a/./b"    -> "../../a/b",
    "../a/../../b"   -> "../../b",
    "./a/b/../../.." -> "..",
    "./logo.svg?url" -> "logo.svg?url",
    "./a*b<c>|\"d"   -> "a*b<c>|\"d",
    "./.hidden/..x"  -> ".hidden/..x"
  )

  "normalisePath" should {
      paths.foreach { (path, expected) =>
          s"read '$path' as '$expected'" in {
              ImportStringHandling.normalisePath(path) shouldBe expected
          }
      }

      "keep a character no file system path may hold" in {
          ImportStringHandling.normalisePath("./lo\u0000go") shouldBe "lo\u0000go"
      }

      "agree with the Unix file system's normalisation of relative paths" in {
          assume(java.io.File.separatorChar == '/')
          val segments = List("", ".", "..", "a", "b.js")
          val built =
              for
                x <- segments
                y <- segments
                z <- segments
                w <- segments
              yield s"./$x/$y/$z/$w"
          (built ++ paths.map(_._1)).foreach { path =>
              withClue(s"'$path': ") {
                  ImportStringHandling.normalisePath(path) shouldBe
                      Paths.get(path).normalize().toString
              }
          }
      }
  }

  "specifierPath" should {
      List(
        "./x.js?v=1"  -> "./x.js",
        "./x.js#a?b"  -> "./x.js",
        "#lib/db"     -> "#lib/db",
        "#lib/db?raw" -> "#lib/db",
        "pkg"         -> "pkg"
      ).foreach { (specifier, expected) =>
          s"read '$specifier' as '$expected'" in {
              JsModules.specifierPath(specifier) shouldBe expected
          }
      }

      "be applied to a relative specifier and not to a package's" in {
          JsModules.resolveRelative("src/a.js", "./b.js?v=1/2") shouldBe "src/b.js"
          JsModules.resolveRelative("src/a.js", "pkg?v=1") shouldBe "pkg?v=1"
      }
  }

  "a stub's full name" should {
      "separate directories with '/' on every platform" in {
          class Names extends XInheritanceFullNamePass(Cpg.emptyCpg):
            override val pathSep: Char                      = ':'
            override val moduleName: String                 = ":program"
            override val fileExt: String                    = ".js"
            def of(importedType: String, inherited: String) = xTypeFullName(importedType, inherited)

          Names().of("lib:base:Base", "Base") shouldBe ("Base" -> "lib/base.js::program:Base")
      }
  }

  "a resolved import" should {
      def read(tagName: String, tagValue: String): Option[ResolvedImport] =
        val cpg = Cpg.emptyCpg
        new CpgPass(cpg):
          override def run(builder: DiffGraphBuilder): Unit =
              builder.addNode(NewTag().name(tagName).value(tagValue))
        .createAndApply()
        ResolvedImport.tagToResolvedImport(cpg.tag.head)

      val specifiers = List("./logo.png", "./logo.png?w=400,800", "./logo.png?w=1,2,3", "a,ALIAS,b")
      val shapes: List[String => ResolvedImport] = List(
        s => ResolvedMethod(s, "url"),
        s => ResolvedMethod(s, "url", Some("url")),
        s => ResolvedMethod("url", "url", Some(s)).copy(receiver = Some(s.replace(",ALIAS,", ","))),
        s => UnknownMethod(s, "url"),
        s => UnknownMethod(s, "url", Some("url")),
        s => ResolvedMember(s, "member"),
        s => ResolvedTypeDecl(s),
        s => UnknownTypeDecl(s),
        s => UnknownImport(s)
      )

      "be read back as it was written, commas in its values included" in {
          for
            specifier <- specifiers
            shape     <- shapes
          do
            val written = shape(specifier)
            read(written.label, written.serialize) shouldBe Some(written)
      }

      "be nothing when the value has another shape" in {
          val values = List(
            "",
            "FULL_NAME",
            "FULL_NAME,a",
            "ALIAS,b,FULL_NAME,a",
            "a,b,c",
            "BASE_PATH,NAME,x"
          )
          for
            name  <- List(RESOLVED_METHOD, UNKNOWN_METHOD, RESOLVED_MEMBER)
            value <- values
          do
            withClue(s"$name '$value': ") {
                read(name, value) shouldBe None
            }
          read("another-tag", "a") shouldBe None
      }
  }
end ImportSpecifierHandlingTests
