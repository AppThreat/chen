package io.shiftleft.semanticcpg.utils

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class RubyApplicationsTests extends AnyWordSpec with Matchers:

  private def areSeparate(a: String, b: String) =
      new RubyApplications(Set(a, b)).areSeparate(a, b)

  "two applications of one repository are separate" in {
      areSeparate("one/app/models/user.rb", "two/app/models/user.rb") shouldBe true
      areSeparate("one/app/models/user.rb", "one/app/views/a.erb") shouldBe false
      areSeparate("one/app/models/user.rb", "lib/user.rb") shouldBe false
  }

  "two versions of one gem are separate" in {
      areSeparate("gems/rack-1.6.0/lib/rack.rb", "gems/rack-2.2.3/lib/rack.rb") shouldBe true
      areSeparate("rack-1.6.0/lib/rack.rb", "rack-2.2.3.pre/lib/rack.rb") shouldBe true
  }

  "a gem is not separate from others and from the code that uses it" in {
      areSeparate("gems/rack-1.6.0/lib/a.rb", "gems/rack-1.6.0/lib/b.rb") shouldBe false
      areSeparate("gems/rack-1.6.0/lib/a.rb", "gems/rack-test-2.1.0/lib/b.rb") shouldBe false
      areSeparate("gems/rack-1.6.0/lib/a.rb", "lib/b.rb") shouldBe false
  }

  "a directory with a number that is no version is not a gem" in {
      areSeparate("chapter-1/a.rb", "chapter-2/a.rb") shouldBe false
  }
end RubyApplicationsTests
