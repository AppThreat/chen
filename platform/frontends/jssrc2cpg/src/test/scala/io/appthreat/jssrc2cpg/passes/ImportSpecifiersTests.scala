package io.appthreat.jssrc2cpg.passes

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

/** The module path a specifier names, as `ImportResolverPass` resolves it. A specifier may carry a
  * query or a fragment, and an ESM import names what it binds; none of that is part of the path
  * (atom#446).
  */
class ImportSpecifiersTests extends AnyWordSpec with Matchers:

  private val cases = List(
    // (importedEntity, expected module path)
    ("../styles.css?<query>", "../styles.css"),
    ("./logo.svg?url", "./logo.svg"),
    ("../lib/data.js?raw", "../lib/data.js"),
    ("../lib/data.js#section", "../lib/data.js"),
    ("./x.js?query=1&other=2#frag", "./x.js"),
    ("../lib/data.js", "../lib/data.js"),
    ("vue", "vue"),
    // the ESM `path:name` shape loses the bound name, queries included
    ("vue:Vue", "vue"),
    ("@vue/composition-api:ref", "@vue/composition-api"),
    ("../lib/data.js?raw:loadData", "../lib/data.js"),
    // a bound name may spell itself with any script or with $
    ("./mod:héllo", "./mod"),
    ("./mod:$x", "./mod"),
    ("./mod:Δx", "./mod"),
    // a leading `#` names a subpath the package's own `imports` field resolves; it is no
    // fragment, and the query after the subpath is
    ("#lib/db", "#lib/db"),
    ("#lib/db:db", "#lib/db"),
    ("#lib/db?raw", "#lib/db"),
    ("#/db", "#/db"),
    // a colon inside the path is not a bound name: no separator after it, or a non-identifier
    // tail (a `file:` URL, a drive). A scheme whose tail is an identifier (`node:fs`) reads as
    // the ESM shape, as the resolver has always read it; such a specifier is external either
    // way, and alias resolution still needs a project file to land on
    ("file:///abs/path/mod.js", "file:///abs/path/mod.js"),
    ("node:fs", "node"),
    ("C:/dir/mod.js", "C:/dir/mod.js"),
    ("data:text/javascript,export {}", "data:text/javascript,export {}"),
    // nothing survives an empty module path
    ("?inline", "")
  )

  "modulePathOf" should {
      cases.foreach { (entity, expected) =>
          s"read the path of '$entity' as '$expected'" in {
              ImportSpecifiers.modulePathOf(entity) shouldBe expected
          }
      }
  }
end ImportSpecifiersTests
