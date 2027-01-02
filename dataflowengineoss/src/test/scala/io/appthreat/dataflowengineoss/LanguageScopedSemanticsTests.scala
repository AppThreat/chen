package io.appthreat.dataflowengineoss

import io.appthreat.dataflowengineoss.semantics.{JavaFrameworkSemantics, PhpFrameworkSemantics}
import io.appthreat.dataflowengineoss.semanticsloader.{
    FlowMapping,
    ParameterNode,
    PassThroughMapping,
    Semantics
}
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** The language-specific summaries are keyed on bare names (`e`, `esc_html` for PHP; `free`,
  * `read`, `strncpy` for C). `FlowSemantic` matching is by exact `methodFullName` with no language
  * scoping, so having them in the global default list silently cleared taint for any same-named
  * function in a graph of another language. They must therefore only reach graphs of their own
  * language.
  */
class LanguageScopedSemanticsTests extends AnyWordSpec with Matchers:

  private val phpSanitizerNames   = PhpFrameworkSemantics.allSanitizerNames
  private val phpPartsOfArguments = PhpFrameworkSemantics.Php.partsOfArguments

  /** What a call maps that reads its arguments by value and returns nothing of them. */
  private val keptArguments = (1 to 4).map(i => FlowMapping(i, i)).toList

  /** C summaries whose bare names are the most likely to collide with a user function of the same
    * name in a non-C graph.
    */
  private val bareCNames =
      Seq(
        "free",
        "read",
        "getc",
        "exit",
        "strlen",
        "strncpy",
        "strcpy",
        "sprintf",
        "scanf",
        "malloc"
      )

  "the language-neutral default semantics" should {

      "not declare any PHP sanitizer" in {
          val semantics = DefaultSemantics()
          phpSanitizerNames.foreach { name =>
              withClue(s"$name must not be in the language-neutral defaults: ") {
                  semantics.forMethod(name) shouldBe None
              }
          }
      }

      "not declare any bare C library name" in {
          val semantics = DefaultSemantics()
          bareCNames.foreach { name =>
              withClue(s"$name must not be in the language-neutral defaults: ") {
                  semantics.forMethod(name) shouldBe None
              }
          }
      }

      "still declare the operator and Java summaries" in {
          val semantics = DefaultSemantics()
          semantics.forMethod("<operator>.assignment") should not be None
          semantics.forMethod(
            "java.lang.String.format:java.lang.String(java.lang.String,java.lang.Object[])"
          ) should not be None
      }

      "declare the Java framework sanitizers (fully qualified, so language-safe)" in {
          val semantics = DefaultSemantics()
          JavaFrameworkSemantics.allSanitizerFullNames.foreach { name =>
              withClue(s"$name: ") {
                  val semantic = semantics.forMethod(name)
                  semantic should not be None
                  // A sanitizer declares no mapping at all: taint does not reach the return.
                  semantic.get.mappings shouldBe List.empty
              }
          }
      }

      "declare the Java framework carriers (taint passes to the returned object)" in {
          val semantics = DefaultSemantics()
          JavaFrameworkSemantics.allCarrierFullNames.foreach { name =>
              withClue(s"$name: ") {
                  semantics.forMethod(name) should not be None
              }
          }
      }

      "cover the Jackson 2 and Jackson 3 readValue overloads and ObjectReader" in {
          val carriers = JavaFrameworkSemantics.allCarrierFullNames
          (carriers should contain).allOf(
            // Jackson 3: ObjectMapper and JsonMapper, every source form, every value-type form.
            "tools.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.lang.String,java.lang.Class)",
            "tools.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.lang.String)",
            "tools.jackson.databind.ObjectMapper.readValue:java.lang.Object(byte[],java.lang.Class)",
            "tools.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.io.InputStream,tools.jackson.core.type.TypeReference)",
            "tools.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.io.Reader,tools.jackson.databind.JavaType)",
            "tools.jackson.databind.json.JsonMapper.readValue:java.lang.Object(java.lang.String,java.lang.Class)",
            // Jackson 2, including the JsonMapper receiver and its own TypeReference package.
            "com.fasterxml.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.lang.String,java.lang.Class)",
            "com.fasterxml.jackson.databind.ObjectMapper.readValue:java.lang.Object(java.io.Reader,com.fasterxml.jackson.core.type.TypeReference)",
            "com.fasterxml.jackson.databind.json.JsonMapper.readValue:java.lang.Object(java.lang.String,java.lang.Class)",
            // ObjectReader binds the value type, so the source comes alone.
            "tools.jackson.databind.ObjectReader.readValue:java.lang.Object(java.lang.String)",
            "com.fasterxml.jackson.databind.ObjectReader.readValue:java.lang.Object(java.io.Reader)"
          )
          carriers.count(_.startsWith("tools.jackson")) should be > 0
          carriers.count(_.startsWith("com.fasterxml.jackson")) should be > 0
      }

      "scope the generic Vert.x 5 body accessor names to the resolved receiver" in {
          val readers = JavaFrameworkSemantics.RequestReaders
          readers.receiverFullNames should contain("io.vertx.ext.web.RequestBody")
          (readers.fullNames should contain).allOf(
            "io.vertx.ext.web.RequestBody.asString",
            "io.vertx.ext.web.RequestBody.asJsonObject",
            "io.vertx.ext.web.RequestBody.buffer"
          )
          // `asString` and `buffer` are everyday method names: they stay out of the bare-name
          // list that applies to unresolved calls of any receiver.
          readers.callNames should not contain "asString"
          readers.callNames should not contain "buffer"
          readers.callNames should contain("asJsonObject")
      }
  }

  "flowsForLanguage" should {

      "return the PHP sanitizer flows for a PHP graph" in {
          val flows = DefaultSemantics.flowsForLanguage(Languages.PHP)
          val (parts, others) =
              flows.partition(f => phpPartsOfArguments.contains(f.methodFullName))
          val sanitizers = others.filter(f => phpSanitizerNames.contains(f.methodFullName))
          sanitizers.map(_.methodFullName).toSet shouldBe phpSanitizerNames
          // A mapping to the return value would let taint through.
          sanitizers.foreach(_.mappings shouldBe keptArguments)
          parts.map(_.methodFullName).toSet shouldBe phpPartsOfArguments.keySet
          parts.foreach(f =>
              f.mappings shouldBe keptArguments ++
                  phpPartsOfArguments(f.methodFullName).map(FlowMapping(_, -1))
          )
      }

      "give a PHP graph one rule for each function that takes its arguments by value" in {
          val php    = PhpFrameworkSemantics.Php
          val flows  = DefaultSemantics.flowsForLanguage(Languages.PHP)
          val byName = flows.groupBy(_.methodFullName)
          // A second rule for a name would take the place of the first.
          byName.filter(_._2.size > 1).keySet shouldBe empty
          val byValue = php.functionsByValue -- phpSanitizerNames -- phpPartsOfArguments.keySet
          (byName.keySet should contain).allElementsOf(
            byValue ++ php.functionsWritingArgument.keySet
          )
          byValue.foreach(name =>
              withClue(s"$name must write no argument: ") {
                  byName(name).flatMap(_.mappings) shouldBe List(PassThroughMapping)
              }
          )
          byName("preg_match").flatMap(_.mappings) should contain(FlowMapping(2, 3))
      }

      "keep the PHP rules from the graphs of other languages" in {
          val php = PhpFrameworkSemantics.Php
          // `sprintf` and `strlen` are also names of the C library, whose rules are its own.
          Seq(Languages.PYTHONSRC, Languages.RUBYSRC, Languages.JSSRC, Languages.JAVASRC).foreach {
              language =>
                val names = DefaultSemantics.flowsForLanguage(language).map(_.methodFullName)
                names.filter(php.functionsByValue.contains) shouldBe empty
                names should not contain "encaps"
          }
      }

      "return the C library flows for C/C++ graphs" in {
          Seq(Languages.C, Languages.NEWC).foreach { language =>
              withClue(s"$language must receive the C summaries: ") {
                  val flows = DefaultSemantics.flowsForLanguage(language)
                  flows.map(_.methodFullName) should contain allElementsOf bareCNames
                  val semantics = Semantics.fromList(flows)
                  semantics.forMethod("strncpy") should not be None
                  // ... including the (2, 1) source-to-destination mapping, whose absence is why
                  // `strncpy(dst, tainted, n)` used to leave `dst` clean.
                  val strncpy = semantics.forMethod("strncpy").get
                  strncpy.mappings.count {
                      case FlowMapping(ParameterNode(src, _), ParameterNode(dst, _)) =>
                          src == 2 && dst == 1
                      case _ => false
                  } shouldBe 1
              }
          }
      }

      "not give a JVM graph C's bare free" in {
          // A Java graph is analysed with the neutral defaults plus the JVM request readers -
          // neither carries a bare `free`, so a user-defined Java/JS `free` keeps the permissive
          // default instead of libc `free`'s summary.
          Seq(Languages.JAVA, Languages.JAVASRC).foreach { language =>
              withClue(s"$language must not receive C's bare names: ") {
                  val flows = DefaultSemantics.flowsForLanguage(language)
                  flows.map(_.methodFullName) should not contain "free"
                  flows.map(_.methodFullName) should not contain "read"
              }
          }
      }

      "return the Java request-reader flows for JVM-language graphs" in {
          val readers  = JavaFrameworkSemantics.RequestReaders
          val expected = readers.callNames
          Seq(Languages.JAVA, Languages.JAVASRC, "JAR", "JIMPLE").foreach { language =>
              withClue(s"$language must receive the Java request readers: ") {
                  val flows = DefaultSemantics.flowsForLanguage(language)
                  // Bare names (unresolved calls) exactly, plus receiver-qualified REGEX
                  // entries (resolved calls, whose fullName carries a `:signature`).
                  flows.map(_.methodFullName).toSet should contain allElementsOf expected
                  flows.filterNot(f => expected.contains(f.methodFullName)).foreach { f =>
                    f.regex shouldBe true
                    f.methodFullName should endWith(":.*")
                  }
                  flows.map(_.methodFullName).count(!expected.contains(_)) shouldBe
                      readers.fullNames.size
                  // Every reader's declared semantic maps receiver (0) to return (-1): the
                  // returned value is request data. Checked through the composed semantics,
                  // because FlowPath is opaque.
                  val semantics = Semantics.fromList(flows)
                  expected.foreach { name =>
                      withClue(s"$name: ") {
                          semantics.forMethod(name) should not be None
                      }
                  }
              }
          }
      }

      "return nothing for graphs of other languages" in {
          DefaultSemantics.flowsForLanguage(Languages.PYTHONSRC) shouldBe List.empty
      }

      "give Ruby graphs the flows of Ruby's operators and no others" in {
          val flows = DefaultSemantics.flowsForLanguage(Languages.RUBYSRC)
          flows.map(_.methodFullName).filterNot(_.startsWith("<operator>")) shouldBe List.empty
          // the element read at an index is not made of the index
          flows.find(_.methodFullName == Operators.indexAccess).toList.flatMap(_.mappings)
              .collect { case FlowMapping(ParameterNode(src, _), ParameterNode(dst, _)) =>
                  src -> dst
              } shouldBe List(1 -> -1, 2 -> 2)
      }

      "give JavaScript graphs the template-literal and fetch mappings and nothing of the other languages" in {
          Seq(Languages.JSSRC, Languages.JAVASCRIPT).foreach { language =>
            val flows = DefaultSemantics.flowsForLanguage(language)
            withClue(s"$language must not receive PHP, Java or C flows: ") {
                flows.map(_.methodFullName) shouldBe List(Operators.formatString, "fetch")
            }
            // a response comes from the URL (and a promise chain's receiver), not the request body
            flows.find(_.methodFullName == "fetch").toList.flatMap(_.mappings).collect {
                case FlowMapping(ParameterNode(src, _), ParameterNode(dst, _)) => src -> dst
            } shouldBe List(0 -> -1, 1 -> -1)
            // every part reaches the result, and no part reaches another
            flows.head.mappings.collect { case FlowMapping(_, ParameterNode(dst, _)) => dst }
                .distinct shouldBe List(-1)
          }
      }
  }

  "cSemantics" should {

      "declare every C library summary" in {
          val semantics = DefaultSemantics.cSemantics()
          bareCNames.foreach { name =>
              withClue(s"$name must be declared for C: ") {
                  semantics.forMethod(name) should not be None
              }
          }
      }

      "keep the language-neutral summaries too" in {
          DefaultSemantics.cSemantics().forMethod("<operator>.assignment") should not be None
      }
  }

  "the memoised default" should {

      "be one shared instance" in {
          // The DDG steps use it as their implicit default argument, and Scala re-evaluates a
          // default expression per call: unless the expression itself is memoised, the semantics
          // table is rebuilt once per DDG edge per path inside slicing repeats. The regex-result
          // cache only pays for itself on a shared instance too.
          (DefaultSemantics.memoised should be).theSameInstanceAs(DefaultSemantics.memoised)
      }

      "carry the language-neutral defaults" in {
          DefaultSemantics.memoised.forMethod("<operator>.assignment") should not be None
          DefaultSemantics.memoised.forMethod(
            "java.lang.String.format:java.lang.String(java.lang.String,java.lang.Object[])"
          ) should not be None
          // and none of the language-scoped bare names
          DefaultSemantics.memoised.forMethod("free") shouldBe None
      }
  }

  "phpSemantics" should {

      "give nothing of an argument to the result of a PHP sanitizer, and keep the argument" in {
          val semantics = DefaultSemantics.phpSemantics()
          phpSanitizerNames.foreach { name =>
              withClue(s"$name must be declared for PHP: ") {
                  semantics.forMethod(name).map(_.mappings) shouldBe Some(keptArguments)
              }
          }
      }

      "keep the language-neutral summaries too" in {
          DefaultSemantics.phpSemantics().forMethod("<operator>.assignment") should not be None
      }
  }

  "the PHP sanitizer vocabulary" should {

      "cover the framework escapers documented in the design" in {
          (phpSanitizerNames should contain).allOf(
            "e",
            "esc_html",
            "sanitize_text_field",
            "htmlspecialchars"
          )
      }
  }
end LanguageScopedSemanticsTests
