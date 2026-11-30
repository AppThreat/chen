package io.appthreat.x2cpg.passes.frontend

import better.files.File
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.{FileSystemException, Files, Path}

/** The config-file pass walks the analysed input and reads what it finds into CONFIG_FILE nodes, so
  * a link out of the input (a committed `settings.toml` pointing at a credential file, say) must
  * not have its target's content brought in under an in-project name.
  */
class XConfigFileCreationPassTests extends AnyWordSpec with Matchers:

  /** Creates a symbolic link at `link` pointing at `target`, skipping the test where the platform
    * refuses to create one.
    */
  private def symlink(link: Path, target: Path): Unit =
      try Files.createSymbolicLink(link, target)
      catch
        case e: UnsupportedOperationException =>
            assume(false, s"this platform cannot create symbolic links: ${e.getMessage}")
        case e: FileSystemException =>
            assume(false, s"this platform refused to create a symbolic link: ${e.getMessage}")

  /** A concrete pass over `.toml` files, shaped the way every frontend's subclass defines one. */
  private def tomlPass(cpg: Cpg): XConfigFileCreationPass =
      new XConfigFileCreationPass(cpg):
        protected val configFileFilters: List[File => Boolean] = List(extensionFilter(".toml"))

  private def cpgFor(root: File): Cpg =
    val cpg = new Cpg()
    new MetaDataPass(cpg, "PYTHON", root.pathAsString).createAndApply()
    tomlPass(cpg).createAndApply()
    cpg

  "XConfigFileCreationPass" should {

      "read a config file inside the input into a CONFIG_FILE node" in {
          File.usingTemporaryDirectory("chen-config-") { outside =>
              File.usingTemporaryDirectory("chen-config-repo-") { repo =>
                (repo / "settings.toml").write("[app]\nkey = \"in-project\"\n")
                val cpg = cpgFor(repo)
                cpg.configFile.name.l shouldBe List("settings.toml")
                cpg.configFile.content.l shouldBe List("[app]\nkey = \"in-project\"\n")
              }
          }
      }

      "not read a config file reached through a link out of the input" in {
          File.usingTemporaryDirectory("chen-config-") { outside =>
              File.usingTemporaryDirectory("chen-config-repo-") { repo =>
                (outside / "secret.toml").write("[secret]\ntoken = \"outside\"\n")
                symlink((repo / "settings.toml").path, (outside / "secret.toml").path)
                val cpg = cpgFor(repo)
                cpg.configFile.l shouldBe empty
              }
          }
      }

      "still read a config file whose link stays inside the input" in {
          File.usingTemporaryDirectory("chen-config-repo-") { repo =>
            (repo / "lib").createDirectory()
            (repo / "lib" / "app.toml").write("[app]\nkey = \"inside\"\n")
            symlink((repo / "settings.toml").path, (repo / "lib" / "app.toml").path)
            val cpg = cpgFor(repo)
            // names are relative paths with the platform's separator, as the pass writes them
            cpg.configFile.name.l.sorted shouldBe List(
              Seq("lib", "app.toml").mkString(java.io.File.separator),
              "settings.toml"
            )
          }
      }
  }
end XConfigFileCreationPassTests
