package io.appthreat.php2atom.parser

import better.files.File
import io.appthreat.php2atom.parser.Domain.PhpFile
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import scala.collection.mutable

class BatchOutputTests extends AnyWordSpec with Matchers:

  /** A project and the output of a batch run for it. A document here holds the path of its source
    * relative to the project, or nothing when it cannot be decoded.
    */
  private class Run(root: File):
    val input: File                         = (root / "in").createDirectory()
    val output: File                        = (root / "out").createDirectory()
    val decoded: mutable.ListBuffer[String] = mutable.ListBuffer.empty
    private val asts                        = mutable.HashMap.empty[String, PhpFile]

    def source(path: String): String =
        (input / path).createIfNotExists(createParents = true).canonicalPath

    def document(name: String, sourcePath: String): PhpFile =
      (output / name).createIfNotExists(createParents = true).writeText(sourcePath)
      asts.getOrElseUpdate(sourcePath, PhpFile(Nil))

    lazy val batch: BatchOutput = new BatchOutput(
      input.canonicalPath,
      File(output.canonicalPath),
      { document =>
        decoded += output.relativize(document).toString.replace('\\', '/')
        Some(document.contentAsString).filter(_.nonEmpty)
            .map(path => BatchParsedFile((input / path).pathAsString, asts(path)))
      }
    )
  end Run

  private def withRun(test: Run => Unit): Unit =
      File.usingTemporaryDirectory("batch-output-")(root => test(new Run(File(root.canonicalPath))))

  "BatchOutput" should {

      "decode only the document of the file that is asked for" in withRun { run =>
        val a   = run.source("a.php")
        val b   = run.source("src/b.php")
        val ofA = run.document("a.php.json", "a.php")
        val ofB = run.document("src/b.php.json", "src/b.php")
        run.batch.size shouldBe 2
        run.decoded shouldBe empty
        (run.batch.astOf(b).get should be).theSameInstanceAs(ofB)
        run.decoded.toList shouldBe List("src/b.php.json")
        (run.batch.astOf(a).get should be).theSameInstanceAs(ofA)
      }

      "find documents that are not named after their source" in withRun { run =>
        val a   = run.source("src/a.php")
        val b   = run.source("b.php")
        val ofA = run.document("src_a.json", "src/a.php")
        val ofB = run.document("b.php.json", "b.php")
        (run.batch.astOf(a).get should be).theSameInstanceAs(ofA)
        (run.batch.astOf(b).get should be).theSameInstanceAs(ofB)
      }

      "go by the source a document states, not by its name" in withRun { run =>
        val a = run.source("a.php")
        run.source("b.php")
        run.document("a.php.json", "b.php")
        run.batch.astOf(a) shouldBe None
      }

      "find the document that was written for a link to the file" in withRun { run =>
        val target = run.source("lib/target.inc")
        (run.input / "link.php").symbolicLinkTo(File(target))
        val ast = run.document("link.php.json", "link.php")
        // the canonical path is that of the target where the Java runtime follows links for it
        (run.batch.astOf((run.input / "link.php").canonicalPath).get should be).theSameInstanceAs(
          ast
        )
      }

      "have no AST for a file without a document or with one that cannot be read" in withRun {
          run =>
            val broken  = run.source("broken.php")
            val missing = run.source("missing.php")
            val good    = run.source("good.php")
            run.document("broken.php.json", "")
            val ast = run.document("good.php.json", "good.php")
            run.batch.astOf(broken) shouldBe None
            run.batch.astOf(missing) shouldBe None
            run.batch.astOf("/elsewhere/good.php") shouldBe None
            (run.batch.astOf(good).get should be).theSameInstanceAs(ast)
      }

      "leave side records out" in withRun { run =>
        run.document("a.php.json", "a.php")
        run.document("errors.jsonl", "a.php")
        run.batch.size shouldBe 1
      }
  }
end BatchOutputTests
