package io.appthreat.x2cpg

import better.files.*
import io.appthreat.x2cpg.utils.IgnoreInWindows
import io.shiftleft.utils.ProjectRoot
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.Inside

import java.nio.file.attribute.PosixFilePermissions
import scala.jdk.CollectionConverters.*
import scala.util.Try
import java.io.FileNotFoundException

class SourceFilesTests extends AnyWordSpec with Matchers with Inside:

  val cSourceFileExtensions = Set(".c", ".h")
  val resourcesRoot         = ProjectRoot.relativise("platform/frontends/x2cpg/src/main/resources")

  "determine source files" when {

      "using regular input file" in {
          SourceFiles.determine(s"$resourcesRoot/testcode/main.c", cSourceFileExtensions).size shouldBe 1
      }

      "using regular input directory" in {
          SourceFiles.determine(s"$resourcesRoot/testcode", cSourceFileExtensions).size shouldBe 3
      }

      "input is symlink to file" in {
          SourceFiles.determine(s"$resourcesRoot/symlink-to-main.c", cSourceFileExtensions).size shouldBe 1
      }
  }

  "throw an exception" when {

      "the input file does not exist" in {
          val result = Try(SourceFiles.determine("path/to/nothing/", cSourceFileExtensions))
          result.isFailure shouldBe true
          result.failed.get shouldBe a[FileNotFoundException]
      }

      "the input file exists, but is not readable" taggedAs IgnoreInWindows in {
          File.usingTemporaryFile() { tmpFile =>
            tmpFile.setPermissions(PosixFilePermissions.fromString("-wx-w--w-").asScala.toSet)
            tmpFile.exists shouldBe true
            tmpFile.isReadable shouldBe false

            val result = Try(SourceFiles.determine(tmpFile.canonicalPath, cSourceFileExtensions))
            result.isFailure shouldBe true
            result.failed.get shouldBe a[FileNotFoundException]
          }
      }
  }

  "determine source files by predicate" should {

      "return the accepted files of the whole tree, sorted" in {
          File.usingTemporaryDirectory("chen-walk-match-") { dir =>
            (dir / "b").createDirectory()
            (dir / "b" / "script").write("x")
            (dir / "a.txt").write("x")
            (dir / "c.txt").write("x")
            val files = SourceFiles.determineMatching(dir.pathAsString) { path =>
                path.getFileName.toString != "c.txt"
            }
            files shouldBe List((dir / "a.txt").pathAsString, (dir / "b" / "script").pathAsString)
          }
      }

      "apply the predicate to a single input file" in {
          val input = s"$resourcesRoot/testcode/main.c"
          SourceFiles.determineMatching(input)(_ => true) should have size 1
          SourceFiles.determineMatching(input)(_ => false) shouldBe empty
      }

      "fail for an input that does not exist" in {
          a[FileNotFoundException] should be thrownBy
              SourceFiles.determineMatching("path/to/nothing/")(_ => true)
      }
  }

  "toAbsolutePath" should {
      "resolve a file against a root directory whose name ends like it" in {
          File.usingTemporaryDirectory("my-f.c") { dir =>
            val root = dir.pathAsString
            SourceFiles.toAbsolutePath("f.c", root) shouldBe dir.path.resolve("f.c").toString
          }
      }

      "give a single input file for its own name" in {
          File.usingTemporaryFile(suffix = ".c") { file =>
              SourceFiles.toAbsolutePath(file.name, file.pathAsString) shouldBe file.pathAsString
          }
      }
  }

  "walking a directory that carries links" should {

      /** The shared shape: a project with `app.c` and `lib/inner.c`, a sibling directory outside
        * it, and every link shape the walk has to decide about. Results are asserted as paths below
        * the project root, so they hold wherever the temp directories land. Windows needs
        * privileges for symlink creation, so every case is ignored there.
        */
      def withLinkedProject(test: File => Unit): Unit =
          File.usingTemporaryDirectory("chen-walk-out-") { outside =>
              File.usingTemporaryDirectory("chen-walk-repo-") { repo =>
                (repo / "app.c").write("int main(void) { return 0; }\n")
                (repo / "lib").createDirectory()
                (repo / "lib" / "inner.c").write("int inner(void) { return 1; }\n")
                (outside / "outside_module.c").write("int outside(void) { return 2; }\n")
                (outside / "more").createDirectory()
                (outside / "more" / "nested.c").write("int nested(void) { return 3; }\n")
                java.nio.file.Files.createSymbolicLink((repo / "shared").path, outside.path)
                java.nio.file.Files.createSymbolicLink(
                  (repo / "helper.c").path,
                  (outside / "outside_module.c").path
                )
                java.nio.file.Files.createSymbolicLink((repo / "alias").path, (repo / "lib").path)
                java.nio.file.Files.createSymbolicLink((repo / "loop").path, repo.path)
                java.nio.file.Files.createSymbolicLink(
                  (repo / "dangling.c").path,
                  (outside / "nowhere.c").path
                )
                test(repo)
              }
          }

      /** Determined files as paths below the walked root. */
      def relNames(root: File, input: File): List[String] =
          SourceFiles.determine(input.pathAsString, Set(".c"))
              .map(p => root.path.relativize(java.nio.file.Paths.get(p)).toString)
              .sorted

      "not follow a link to a directory or to a file outside the input" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
            val names = relNames(repo, repo)
            names should not contain "shared/outside_module.c"
            names should not contain "shared/more/nested.c"
            names should not contain "helper.c"
            // the links themselves are left untouched on disk
            (repo / "shared").exists shouldBe true
            (repo / "helper.c").exists shouldBe true
          }
      }

      "still follow a link that stays inside the input" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
              relNames(repo, repo) should contain("alias/inner.c")
          }
      }

      "report the in-project files once each with unchanged names" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
              relNames(repo, repo) shouldBe List("alias/inner.c", "app.c", "lib/inner.c")
          }
      }

      "give a predicate walk the same links as a walk by extension" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
              SourceFiles.determineMatching(repo.pathAsString)(_.toString.endsWith(".c")) shouldBe
                  SourceFiles.determine(repo.pathAsString, Set(".c"))
          }
      }

      "end a link cycle without error" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
              noException should be thrownBy relNames(repo, repo)
          }
      }

      "ignore a dangling link without failing the walk" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
            noException should be thrownBy relNames(repo, repo)
            relNames(repo, repo) should not contain "dangling.c"
          }
      }

      "walk a project whose input path is itself a link" taggedAs IgnoreInWindows in {
          withLinkedProject { repo =>
              File.usingTemporaryDirectory("chen-walk-linkroot-") { linkRoot =>
                java.nio.file.Files.createSymbolicLink((linkRoot / "proj").path, repo.path)
                val files = SourceFiles.determine((linkRoot / "proj").pathAsString, Set(".c"))
                files should have size 3
                files.map(p => File(p).name).sorted shouldBe List("app.c", "inner.c", "inner.c")
              }
          }
      }
  }
end SourceFilesTests
