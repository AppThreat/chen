package io.appthreat.pysrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.toExtendedCfgNode
import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** A field is not only read and written under its own name: `__dict__` is every field, and a
  * property, a descriptor or `__setattr__` reads and writes other fields.
  */
class PythonFieldViewTests extends PySrc2CpgFixture(withOssDataflow = true):

  /** Whether the parameter `value` of `handler` reaches `sink`. */
  private def reaches(program: String): Boolean =
    val cpg    = code(program.stripMargin)
    def source = cpg.method.name("handler").parameter.name("value")
    cpg.call.name("sink").argument(1).reachableByFlows(source).nonEmpty

  private def job(method: String): String =
      s"""import json
         |
         |class Job:
         |$method
         |
         |def handler(value):
         |    job = Job()
         |    job.cmd = value
         |    job.run()
         |""".stripMargin

  "a view of the whole object" should:
    "hold every field when it is serialised" in:
      reaches(job("""    def run(self):
                    |        sink(json.dumps(self.__dict__))""".stripMargin)) shouldBe true

    "hold every field when it is returned" in:
      reaches("""
        |class Job:
        |    def view(self):
        |        return self.__dict__
        |
        |def handler(value):
        |    job = Job()
        |    job.cmd = value
        |    sink(job.view()["cmd"])
        |""") shouldBe true

    "hold every field when it is iterated or indexed" in:
      reaches(job("""    def run(self):
                    |        for key, item in self.__dict__.items():
                    |            sink(item)""".stripMargin)) shouldBe true
      reaches(job("""    def run(self):
                    |        sink(self.__dict__["cmd"])""".stripMargin)) shouldBe true

  "a property" should:
    "write an unknown field through its setter" in:
      reaches("""
        |class Host:
        |    @property
        |    def host(self):
        |        return self._host
        |
        |    @host.setter
        |    def host(self, value):
        |        self._host = value
        |
        |    def ping(self):
        |        sink(self._host)
        |
        |def handler(value):
        |    h = Host()
        |    h.host = value
        |    h.ping()
        |""") shouldBe true

    "read other fields when it is made by a call" in:
      reaches("""
        |class Old:
        |    def _get_cmd(self):
        |        return self._cmd
        |
        |    cmd = property(_get_cmd)
        |
        |    def run(self):
        |        sink(self.cmd)
        |
        |def handler(value):
        |    o = Old()
        |    o._cmd = value
        |    o.run()
        |""") shouldBe true

    "read other fields when a decorator of another name makes it" in:
      reaches("""
        |from pyramid.decorator import reify
        |
        |class Cmd:
        |    @reify
        |    def line(self):
        |        return self.raw
        |
        |    def run(self):
        |        sink(self.line)
        |
        |def handler(value):
        |    c = Cmd()
        |    c.raw = value
        |    c.run()
        |""") shouldBe true

  "a class that answers writes itself" should:
    "keep the flow through __setattr__" in:
      reaches("""
        |class Prefixed:
        |    def __setattr__(self, key, value):
        |        object.__setattr__(self, "_" + key, value)
        |
        |    def run(self):
        |        sink(self._cmd)
        |
        |def handler(value):
        |    p = Prefixed()
        |    p.cmd = value
        |    p.run()
        |""") shouldBe true

    "keep the flow through a descriptor" in:
      reaches("""
        |class Raw:
        |    def __set__(self, obj, value):
        |        obj._raw = value
        |
        |class Task:
        |    cmd = Raw()
        |
        |    def run(self):
        |        sink(self._raw)
        |
        |def handler(value):
        |    t = Task()
        |    t.cmd = value
        |    t.run()
        |""") shouldBe true

  "a plain object" should:
    "keep its fields apart" in:
      reaches(job("""    def run(self):
                    |        sink(self.other)""".stripMargin)) shouldBe false
end PythonFieldViewTests
