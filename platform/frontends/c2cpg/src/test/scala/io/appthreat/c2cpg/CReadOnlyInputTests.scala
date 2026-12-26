package io.appthreat.c2cpg

import better.files.File
import _root_.io.appthreat.x2cpg.testfixtures.SourceTrees
import _root_.io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** A read-only source without a cache directory: nothing is cached and no file is lost, also when
  * each unit is parsed in a worker process, which hands its AST over through a directory.
  */
class CReadOnlyInputTests extends AnyWordSpec with Matchers:

  "c2cpg on a read-only input" should:
    for isolate <- Seq(false, true) do
      s"keep every function (isolate = $isolate)" in File.usingTemporaryDirectory("creadonly") {
          work =>
            val input = (work / "input").createDirectories()
            (input / "a.c").write("int bar(int);\nint foo(int x) { return bar(x); }\n")
            (input / "b.c").write("int bar(int y) { return y + 1; }\n")
            val out = work / "out.atom"
            SourceTrees.readOnly(input) {
                val cpg = new C2Cpg().createCpg(
                  Config()
                      .withInputPath(input.pathAsString)
                      .withOutputPath(out.pathAsString)
                      .withCIsolate(isolate)
                ).get
                try
                    cpg.method.internal.nameExact("foo", "bar").name.l.distinct.sorted shouldBe List(
                      "bar",
                      "foo"
                    )
                finally cpg.close()
                (input / ".chen").exists shouldBe false
            }
      }
end CReadOnlyInputTests
