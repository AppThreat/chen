package io.appthreat.jssrc2cpg.passes

/** The module path inside a JS import specifier.
  *
  * A specifier often names more than a module: an ESM import carries the name it binds (`vue:Vue`),
  * and bundlers and loaders pick a representation of the module through a query
  * (`styles.css?inline`, `worker.js?worker`, `data.js?raw`) or a fragment (`mod.js#section`).
  * Resolution wants only the module path. Node reads a specifier as a URL and drops the search and
  * the fragment before a `file:` URL becomes a path; Windows rejects `?`, `<`, `>` and `|` out of
  * hand with InvalidPathException, which used to fail the whole pass (atom#446). A leading `#` is
  * no fragment: it names a subpath the package's own `imports` field resolves (`#lib/db`), so it
  * stays.
  */
object ImportSpecifiers:

  /** The module path of `importedEntity`: without the bound name of the ESM `path:name` shape
    * (`vue-router:useRoute` gives `vue-router`), and without everything from the first `?` or `#`
    * (`../styles.css?inline` gives `../styles.css`, `./x.js?a#b` gives `./x.js`), except that a
    * leading `#` is kept for the subpath imports it introduces (`#lib/db?raw` gives `#lib/db`).
    *
    * The ESM shape is told from a colon inside the path by what follows it: a bound name is an
    * identifier, letters of any script and `$` included, while `file:///abs/x.js` or `C:/dir/x.js`
    * continue with a separator and are kept whole. The specifiers no loader can distinguish, a
    * Windows drive-relative path (`C:foo`) and a module whose file name itself ends in an
    * identifier after a colon, read as the ESM shape, as does a scheme whose tail is one (`node:fs`
    * reads as `node`); none of them resolve as a project file either way.
    */
  def modulePathOf(importedEntity: String): String =
    val withoutBoundName = importedEntity.indexOf(':') match
      case -1 => importedEntity
      case sep =>
          val (path, boundName) = importedEntity.splitAt(sep)
          if boundName.tail.forall(c => c.isLetterOrDigit || c == '_' || c == '$') then path
          else importedEntity
    // a leading `#` names a subpath of the importing package, so the search for a query or a
    // fragment starts past it
    val from            = if withoutBoundName.startsWith("#") then 1 else 0
    val queryOrFragment = withoutBoundName.indexWhere(c => c == '?' || c == '#', from)
    if queryOrFragment < 0 then withoutBoundName else withoutBoundName.take(queryOrFragment)
end ImportSpecifiers
