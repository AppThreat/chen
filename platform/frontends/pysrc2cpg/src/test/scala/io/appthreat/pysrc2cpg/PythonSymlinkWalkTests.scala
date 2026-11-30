package io.appthreat.pysrc2cpg

import io.shiftleft.semanticcpg.language.*
import org.scalatest.{Ignore, Tag}
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Path}

/** The source walk must not bring a module reached through a link out of the input into the CPG,
  * under its in-project link name or any other.
  */
class PythonSymlinkWalkTests extends PySrc2CpgFixture(withOssDataflow = false):

  private object LinkDependent
      extends Tag(
        if System.getProperty("os.name").toLowerCase.contains("windows") then
          classOf[Ignore].getName
        else ""
      )

  private def symlink(link: Path, target: Path): Unit =
      Files.createSymbolicLink(link, target)

  /** A project with one module, a sibling directory outside it holding a second module, and two
    * links into it: a directory link and a file link.
    */
  private def projectWithOutsideLinks(dir: java.io.File): Path =
    val outside = Files.createTempDirectory("chen-py-walk-outside")
    Files.writeString(
      outside.resolve("outside_module.py"),
      "import subprocess\n\n\ndef run_outside():\n    subprocess.run(['echo', 'outside'])\n\n\nrun_outside()\n"
    )
    symlink(dir.toPath.resolve("shared"), outside)
    symlink(dir.toPath.resolve("helper.py"), outside.resolve("outside_module.py"))
    outside

  "the source walk" should {

      "not bring a module linked out of the input into the CPG" taggedAs LinkDependent in {
          val cpg = code(
            "import os\n\n\ndef main():\n    print(os.getcwd())\n\n\nmain()\n",
            "app.py"
          ).withProjectSetup(projectWithOutsideLinks)

          cpg.file.name.l.foreach { name =>
              (name should not).include("outside_module")
          }
          cpg.method.fullName.l.exists(_.contains("run_outside")) shouldBe false
          cpg.method.fullName.l.exists(_.contains("main")) shouldBe true
      }

      "still ingest a module whose link stays inside the input" taggedAs LinkDependent in {
          val cpg = code(
            "def inner():\n    return 1\n",
            "lib/inner.py"
          ).withProjectSetup { dir =>
              symlink(dir.toPath.resolve("alias.py"), dir.toPath.resolve("lib/inner.py"))
          }

          cpg.method.fullName.l.exists(_.contains("inner")) shouldBe true
      }
  }
end PythonSymlinkWalkTests
