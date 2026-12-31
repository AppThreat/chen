package io.appthreat.x2cpg.passes.taggers

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import scala.util.Random

class RubyConstantIndexTests extends AnyWordSpec with Matchers:

  private def index(paths: String*): RubyConstantIndex =
      RubyConstantIndex(paths.map(_.split("::").toList).zipWithIndex)

  "RubyConstantIndex" should {

      "match a constant only where the code writes the whole name" in {
          val http = index("HTTP")
          Seq(
            "HTTP",
            "HTTP.get(url)",
            "::HTTP::Client.new",
            "foo(HTTP)",
            "Http::Client",
            "x = HTTP\nfoo"
          ).foreach(code => withClue(code)(http.matching(code) shouldBe Seq(0)))
          Seq(
            "",
            "HTTP_PROXY",
            "headers[\"HTTP_ACCEPT\"]",
            "MY_HTTP",
            "HTTPS.get",
            "HTTP2",
            "Net::HTTP.get(uri)",
            "Net::HTTP_X",
            "http.get",
            ":HTTP",
            "a:::HTTP"
          ).foreach(code => withClue(code)(http.matching(code) shouldBe empty))
          http.matching(null) shouldBe empty
      }

      "let the longest path win at each place in the code" in {
          val gems = index("Rack", "Rack::Attack", "Rack::Attack::Store")
          gems.matching("Rack::Attack.throttle(req)") shouldBe Seq(1)
          gems.matching("Rack::Attack::Store::X.new") shouldBe Seq(2)
          gems.matching("Rack::Attacker.new") shouldBe Seq(0)
          gems.matching("Rack::Attack.new(Rack::Utils.escape(x))") shouldBe Seq(0, 1)
          gems.matching("Rack::\nAttack") shouldBe Seq(0)
      }

      "return every id of one path, and names with characters no constant has" in {
          val gems = index("JSON", "Json", "HttpParser.rb")
          gems.matching("JSON.parse(x)") shouldBe Seq(0, 1)
          gems.matching("HttpParser.rb") shouldBe Seq(2)
          gems.matching("HttpParserXrb") shouldBe empty
          RubyConstantIndex(Seq(List("") -> 0, Nil -> 1)).matching("::") shouldBe empty
      }

      "find each path where a regular expression search for it does" in {
          // The search for one path, as it is when no longer path competes with it
          def search(path: String): String =
            val names = path.split("::").map(n => s"${n.head}(?i:${n.tail})").mkString("::")
            s"(?s)((.*[^A-Za-z0-9_:])|)(::)?$names(::.*|\\..*|[^A-Za-z0-9_].*)?"
          val random = new Random(7)
          val pieces =
              Vector("A", "Ab", "aB", "AB", "b", "_", ":", "::", "::", ".", " ", "\n", "é", "1")
          val paths = Vector("A", "Ab", "Ab::A", "A::Ab::B", "A1")
          val alone = paths.map(path => search(path).r -> index(path))
          (1 to 20000).foreach { _ =>
            val code = Seq.fill(random.nextInt(9))(pieces(random.nextInt(pieces.size))).mkString
            alone.foreach { (regex, one) =>
                withClue(s"$regex on '$code'")(one.matching(code).nonEmpty shouldBe
                    regex.matches(code))
            }
          }
      }
  }
end RubyConstantIndexTests
