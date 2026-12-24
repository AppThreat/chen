package io.appthreat.ruby2atom

import better.files.File
import io.appthreat.ruby2atom.astcreation.RubyIntermediateAst.{StatementList, TextSpan}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class SourcePathTests extends AnyWordSpec with Matchers:

  private def parsed(relative: String, full: String) =
      Ruby2Atom.ParsedFile(
        relative,
        full,
        StatementList(Nil)(TextSpan(None, None, None, None, None, ""))
      )

  "sourcePath" should {
      "spell a file as the input directory is spelled, whatever the generator wrote" in {
          File.usingTemporaryDirectory("rubySourcePath") { dir =>
              Ruby2Atom.sourcePath(
                dir.pathAsString,
                parsed("lib/user.rb", "C:/Users/runneradmin/project/lib/user.rb")
              ) shouldBe (dir / "lib" / "user.rb").pathAsString
          }
      }

      "keep the path of a single file given as the input" in {
          File.usingTemporaryFile("rubySourcePath", ".rb") { file =>
              Ruby2Atom.sourcePath(
                file.pathAsString,
                parsed(file.name, file.pathAsString)
              ) shouldBe file.pathAsString
          }
      }
  }
end SourcePathTests
