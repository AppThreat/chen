package io.appthreat.pysrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.toExtendedCfgNode
import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** A call of a standard library function does not change the module, unless the module keeps what
  * it is handed. Anything else is changed by a call written as a statement when the file takes
  * something back from it.
  */
class PythonPackageCallTests extends PySrc2CpgFixture(withOssDataflow = true):

  private def reaches(cpg: Cpg, sink: String): Boolean =
    def source = cpg.parameter.name("title")
    cpg.call.name(sink).argument(1).reachableByFlows(source).nonEmpty

  "a standard library module" should:
    lazy val cpg = code(
      """
        |import json
        |import os.path as p
        |
        |def b(title):
        |    p.normpath(title)
        |    after_normpath(p.sep)
        |
        |def c(title):
        |    json.put(title)
        |    after_put(json.get())
        |""".stripMargin,
      "a.py"
    ).moreCode(
      """
        |import os
        |
        |def d(title):
        |    os.putenv("TOOL", title)
        |    stored(os.getenv("TOOL"))
        |""".stripMargin,
      "b.py"
    ).moreCode(
      """
        |import os
        |
        |def a(title):
        |    os.popen("echo " + title)
        |    os.system("ls")
        |""".stripMargin,
      "c.py"
    )

    "not be changed by a call of its function" in:
      reaches(cpg, "after_normpath") shouldBe false
      reaches(cpg, "after_put") shouldBe false
      reaches(cpg, "system") shouldBe false

    "be changed when it keeps what it is handed and something is taken back" in:
      reaches(cpg, "stored") shouldBe true

  "a third party package" should:
    lazy val cpg = code(
      """
        |import jobs
        |from store import cache
        |import requests
        |
        |def a(title):
        |    jobs.push(title)
        |    popped(jobs.pop())
        |
        |def b(title):
        |    cache.put("k", title)
        |    fetched(cache.fetch("k"))
        |
        |def c(title):
        |    use(requests.get(title))
        |    after_get(requests.codes)
        |""".stripMargin,
      "a.py"
    )

    "be changed by a statement when something is taken back from it" in:
      reaches(cpg, "popped") shouldBe true
      reaches(cpg, "fetched") shouldBe true

    "stay as it was after a call whose result is used" in:
      reaches(cpg, "after_get") shouldBe false

  "an import that can be the project's own" should:
    lazy val cpg = code(
      """
        |from shared.store import store
        |import settings
        |from . import registry
        |import logging
        |from flask import session
        |
        |def a(title):
        |    store.put(title)
        |    unread_module(store.get())
        |
        |def b(title):
        |    settings.put(title)
        |    unread_sibling(settings.get())
        |
        |def c(title):
        |    registry.put(title)
        |    relative(registry.get())
        |
        |def d(title):
        |    logging.put(title)
        |    shadowed(logging.get())
        |
        |def e(title):
        |    session.update({"name": title})
        |    imported_object(session.get("name"))
        |""".stripMargin,
      "app/a.py"
    ).moreCode("LEVEL = 1\n", "app/logging/config.py")

    "be changed by a call on it" in:
      Seq("unread_module", "unread_sibling", "relative", "shadowed", "imported_object")
          .filterNot(reaches(cpg, _)) shouldBe empty
  "a package object whose result is used" should:
    def stored(write: String, key: String): Boolean =
      val cpg = code(s"""
        |from django.core.cache import cache
        |
        |def a(title):
        |    $write
        |    after_add(cache.get("$key"))
        |""".stripMargin)
      reaches(cpg, "after_add")

    "be changed when the same key is read back" in:
      stored("added = cache.add(\"cmd\", title)", "cmd") shouldBe true
      stored("if cache.add(\"job\", title):\n        pass", "job") shouldBe true

    "stay as it was when another key is read" in:
      stored("added = cache.add(\"cmd\", title)", "other") shouldBe false

end PythonPackageCallTests
