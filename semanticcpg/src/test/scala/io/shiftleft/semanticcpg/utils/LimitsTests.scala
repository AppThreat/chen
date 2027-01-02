package io.shiftleft.semanticcpg.utils

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class LimitsTests extends AnyWordSpec with Matchers:

  private def read(properties: (String, String)*)(environment: (String, String)*): Int =
      Limits.read("php-values", 256, properties.toMap.get, environment.toMap.get)

  "a limit" should {

      "have its default when nothing sets it" in {
          read()() shouldBe 256
      }

      "be read from the system property and from the environment, the property first" in {
          read("chen.limit.php-values" -> "512")() shouldBe 512
          read()("CHEN_LIMIT_PHP_VALUES" -> "64") shouldBe 64
          read("chen.limit.php-values" -> "512")("CHEN_LIMIT_PHP_VALUES" -> "64") shouldBe 512
      }

      "keep its default for what is not a whole number above zero" in {
          List("many", "0", "-1", "1.5", "", "99999999999").foreach { text =>
              read("chen.limit.php-values" -> text)() shouldBe 256
          }
      }
  }
end LimitsTests
