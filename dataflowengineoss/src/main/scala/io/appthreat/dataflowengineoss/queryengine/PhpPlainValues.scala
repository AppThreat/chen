package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

/** The PHP expressions whose value holds nothing of what they are given.
  *
  *   - A number, a truth value or a digest: `(int) $x`, `strlen($x)`, `$x * 2`, `$a === $b`. Nobody
  *     can put a command or a tag into one.
  *   - A variable after `unset($x)`.
  *   - A value that is bound to a prepared statement, which the database never reads as SQL.
  *   - An argument quoted by `escapeshellarg`, for a shell.
  *
  * A query that begins at such a call, `md5($password)`, asks what the call is given and is
  * answered as for any other call.
  */
private[queryengine] object PhpPlainValues:

  private val PlainFunctions = Set(
    "abs",
    "absint",
    "array_is_list",
    "array_key_exists",
    "array_product",
    "array_sum",
    "bindec",
    "boolval",
    "cal_days_in_month",
    "ceil",
    "checkdate",
    "class_exists",
    "cos",
    "count",
    "crc32",
    "ctype_alnum",
    "ctype_alpha",
    "ctype_digit",
    "ctype_lower",
    "ctype_space",
    "ctype_upper",
    "ctype_xdigit",
    "date_create",
    "date_create_immutable",
    "decbin",
    "dechex",
    "decoct",
    "disk_free_space",
    "doubleval",
    "exp",
    "file_exists",
    "fileatime",
    "filectime",
    "filemtime",
    "fileperms",
    "filesize",
    "floatval",
    "floor",
    "fmod",
    "function_exists",
    "gettype",
    "gmmktime",
    "hash",
    "hash_equals",
    "hash_file",
    "hash_hmac",
    "hexdec",
    "iconv_strlen",
    "in_array",
    "intdiv",
    "intval",
    "ip2long",
    "is_a",
    "is_array",
    "is_bool",
    "is_callable",
    "is_countable",
    "is_dir",
    "is_file",
    "is_float",
    "is_int",
    "is_iterable",
    "is_link",
    "is_null",
    "is_numeric",
    "is_object",
    "is_readable",
    "is_resource",
    "is_scalar",
    "is_string",
    "is_subclass_of",
    "is_writable",
    "key_exists",
    "levenshtein",
    "log",
    "log10",
    "mb_stripos",
    "mb_strlen",
    "mb_strpos",
    "mb_strripos",
    "mb_strrpos",
    "mb_substr_count",
    "md5",
    "md5_file",
    "method_exists",
    "mktime",
    "octdec",
    "ord",
    "password_hash",
    "password_needs_rehash",
    "password_verify",
    "preg_match",
    "preg_match_all",
    "property_exists",
    "random_int",
    "round",
    "sha1",
    "sha1_file",
    "similar_text",
    "sin",
    "sizeof",
    "spl_object_id",
    "sqrt",
    "str_contains",
    "str_ends_with",
    "str_starts_with",
    "strcasecmp",
    "strcmp",
    "strcspn",
    "stripos",
    "strlen",
    "strnatcasecmp",
    "strnatcmp",
    "strncasecmp",
    "strncmp",
    "strpos",
    "strripos",
    "strrpos",
    "strspn",
    "strtotime",
    "substr_compare",
    "substr_count",
    "tan",
    "version_compare"
  )

  /** The plain functions that write one of their arguments, as `preg_match` does its matches. */
  private val Writers = Set("preg_match", "preg_match_all", "similar_text")

  private val PlainTypes =
      Set("int", "integer", "float", "double", "real", "bool", "boolean", "unset")

  private val PlainOperators = Set(
    "<operator>.spaceship",
    Operators.subtraction,
    Operators.minus,
    Operators.shiftLeft,
    Operators.arithmeticShiftRight,
    Operators.multiplication,
    Operators.division,
    Operators.modulo,
    Operators.exponentiation,
    Operators.equals,
    Operators.notEquals,
    Operators.lessThan,
    Operators.lessEqualsThan,
    Operators.greaterThan,
    Operators.greaterEqualsThan,
    Operators.compare,
    Operators.logicalAnd,
    Operators.logicalOr,
    Operators.logicalNot,
    Operators.instanceOf,
    "<operator>.identical",
    "<operator>.notIdentical",
    "<operator>.logicalXor"
  )

  /** The operators that also join two arrays or work on the bytes of two texts, but give a number
    * when one operand is a number.
    */
  private val Additions =
      Set(Operators.addition, Operators.plus, Operators.and, Operators.or, Operators.xor)

  /** A pattern for every character that is not a digit, a point or a sign. */
  private val AllButDigits = """([/#~@!%])(\\D|\[\^(0-9|\\d)(\\?[.-])*\])[+]?\1[imsu]*""".r

  private val EnumLookups = Set("from", "tryFrom")

  private val enums = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Set[String]]()
  )

  private val Unset          = "unset"
  private val ShellArgument  = "escapeshellarg"
  private val ShellFunctions = Set("exec", "passthru", "popen", "proc_open", "shell_exec", "system")

  /** The argument with the query, for the functions and methods that take values to bind after it.
    */
  private val QueryFunctions =
      Map("mysqli_execute_query" -> 2, "pg_query_params" -> 2, "sqlsrv_query" -> 2)
  private val QueryMethods = Set("executeQuery", "executeStatement")
  private val FacadeMethods =
      Set("affectingStatement", "delete", "insert", "select", "selectOne", "statement", "update")

  /** Whether the value of `node` holds nothing of its arguments. */
  def isPlain(node: StoredNode): Boolean =
      node match
        case call: Call =>
            (PlainFunctions.contains(call.name) && call.methodFullName == call.name ||
                PlainOperators.contains(call.name) ||
                call.name == Operators.cast && call.argumentOption(1).exists(t =>
                    PlainTypes.contains(t.code.toLowerCase)
                ) ||
                Additions.contains(call.name) &&
                (call.argument.exists(isNumber) || call.argument.size == 1) ||
                keepsOnlyDigits(call) || isNumberFilter(call) || isPort(call) || isCaseOfEnum(
                  call
                ) ||
                runsPlainFunction(call)) && isPhp(call)
        case _ => false

  /** `preg_replace("/[^0-9]/", "", $x)`, which leaves no more of the value than a number has. */
  private def keepsOnlyDigits(call: Call): Boolean =
      call.name == "preg_replace" && call.methodFullName == call.name &&
          call.argument.size == 3 &&
          call.argumentOption(1).flatMap(PhpCallbacks.literal).exists(AllButDigits.matches) &&
          call.argumentOption(2).flatMap(PhpCallbacks.literal).exists(_.forall(isDigit))

  private def isDigit(c: Char): Boolean = c >= '0' && c <= '9'

  /** `filter_var($x, FILTER_VALIDATE_INT)`, where no default is given that may be something else.
    */
  private def isNumberFilter(call: Call): Boolean =
      call.name == "filter_var" && call.methodFullName == call.name &&
          call.argument.size == 2 && call.argumentOption(2).exists(filter =>
              PhpFrameworkSemantics.Php.numberFilters.contains(filter.code.stripPrefix("\\"))
          )

  private def isPort(call: Call): Boolean =
      call.name == "parse_url" && call.methodFullName == call.name &&
          call.argumentOption(2).exists(_.code.stripPrefix("\\") == "PHP_URL_PORT")

  /** The arguments that say what to look for, or are given a count. */
  private val SearchArguments =
      Map("preg_replace" -> Set(1, 4, 5), "str_ireplace" -> Set(1, 4), "str_replace" -> Set(1, 4))

  /** The position of the format, after which the values follow. */
  private val Formatters = Map("fprintf" -> 2, "printf" -> 1, "sprintf" -> 1)

  private val Conversion =
      """%(?:(\d+)\$)?(?:[-+ 0]|'.)*\d*(?:\.\d+)?([a-zA-Z%])""".r

  private val NumberConversions = "bdeEfFgGhHouxX".toSet

  /** Whether the result of `call` holds nothing of this argument, which decides at most which of
    * the others it is made of: `$x` in `$x ? "a" : "b"`, in `sprintf("%d", $x)` and in
    * `str_replace($x, "a", $s)`.
    */
  private def isLeftOut(argument: Expression, call: Call): Boolean =
      call.name match
        case Operators.conditional               => argument.argumentIndex == 1 && isPhp(call)
        case name if call.methodFullName != name => false
        case name if SearchArguments.contains(name) =>
            SearchArguments(name).contains(argument.argumentIndex) && isPhp(call)
        case name if Formatters.contains(name) =>
            val format = Formatters(name)
            argument.argumentIndex > format && isPhp(call) &&
            call.argumentOption(format).flatMap(PhpCallbacks.literal).exists(
              isWrittenAsNumber(_, argument.argumentIndex - format)
            )
        case _ => false

  /** Whether `format` shows the value at `position` as a number only. */
  private def isWrittenAsNumber(format: String, position: Int): Boolean =
    val conversions = Conversion.findAllMatchIn(format).filter(_.group(2) != "%").toList
    val numbered    = conversions.exists(_.group(1) != null)
    val ofPosition =
        if numbered then conversions.filter(_.group(1) == position.toString)
        else conversions.slice(position - 1, position)
    !format.contains("*") && ofPosition.nonEmpty &&
    (!numbered || conversions.forall(_.group(1) != null)) &&
    ofPosition.forall(c => NumberConversions.contains(c.group(2).head))

  /** `Status::from($x)` is one of the cases that the enum declares. */
  private def isCaseOfEnum(call: Call): Boolean =
      EnumLookups.contains(call.name) &&
          enumsOf(call.graph).exists(name =>
              call.methodFullName.startsWith(name) &&
                  call.methodFullName.length == name.length + 2 + call.name.length
          )

  private def enumsOf(graph: overflowdb.Graph): Set[String] =
      enums.computeIfAbsent(
        graph,
        g =>
            Cpg(using g).typeDecl.isExternal(false)
                .filter(_.member.code.exists(_.startsWith("case "))).fullName.toSet
      )

  /** `array_map("intval", $a)`, and `$f($x)` where `$f` can only be such a function. */
  private def runsPlainFunction(call: Call): Boolean =
      CallSemantics.namesRun(call).exists(_.forall(PlainFunctions.contains)) ||
          PhpCallbacks.of(call).filter(_.result == PhpCallbacks.Result.OfCallback)
              .flatMap(PhpCallbacks.functionArgument(call, _)).flatMap(PhpCallbacks.literal)
              .exists(name => PlainFunctions.contains(name.stripPrefix("\\").toLowerCase))

  /** `$a + $b` joins two arrays or is a number, and an array is no text. */
  def isSumAsText(node: StoredNode, path: SharedPath): Boolean =
      node match
        case sum: Call => sum.name == Operators.plus && isPhp(sum) && PhpTexts.endsAsText(path)
        case _         => false

  /** `$a + $b` may also join two arrays, but not where one of them is a number. */
  private def isNumber(e: Expression): Boolean =
      e match
        case l: Literal => l.code.headOption.exists(c => c.isDigit || c == '.')
        case c: Call    => !Additions.contains(c.name) && isPlain(c)
        case _          => false

  /** Whether `value` is quoted for the shell that the query's sink runs. */
  def isQuotedFor(sink: StoredNode, value: StoredNode): Boolean =
      (value, sink) match
        case (quoted: Call, run: Call) =>
            isPhp(quoted) && ShellFunctions.contains(run.name) &&
            (quoted.name == ShellArgument ||
                CallSemantics.namesRun(quoted).exists(_.forall(name =>
                    name == ShellArgument || PlainFunctions.contains(name)
                )))
        case _ => false

  /** The argument of `call` that is its query, where the others are only bound to it. */
  def queryOf(call: Call): Option[Int] =
      if !mayBindValues(call.name) || !isPhp(call) then None
      else
        QueryFunctions.get(call.name).orElse {
            val before = call.code.takeWhile(_ != '(')
            Option.when(
              QueryMethods.contains(call.name) && before.contains("->") ||
                  call.name == "prepare" && before.endsWith("wpdb->prepare") ||
                  FacadeMethods.contains(call.name) &&
                  (before == "DB::" + call.name || before.endsWith("\\DB::" + call.name))
            )(1)
        }

  private def mayBindValues(name: String): Boolean =
      name == "prepare" || QueryFunctions.contains(name) || QueryMethods.contains(name) ||
          FacadeMethods.contains(name)

  /** Leaves out of `parents` what `node` does not hold.
    *
    * @param isSink
    *   whether the query begins at `node`
    * @param asked
    *   the element of `node` that is read next, see [[FieldAsked]]
    */
  def without(
    node: StoredNode,
    parents: Vector[PathElement],
    isSink: Boolean,
    asked: Option[String]
  ): Vector[PathElement] =
    val held = node match
      case call: Call if !isSink && isPlain(call) => parents.filterNot(isArgumentOf(_, call))
      case function: Call if function.inCall.exists(namesFunctionOf(function, _)) =>
          parents.filterNot(p => function.inCall.exists(isArgumentOf(p, _)))
      case call: Call =>
          queryOf(call).fold(parents.filterNot(p =>
              isArgumentOf(p, call) && {
                  val argument = p.node.asInstanceOf[Expression]
                  isLeftOut(argument, call) ||
                  !isSink && PhpUnusedParameters.isUnused(argument, call)
              }
          ))(query =>
              parents.filterNot(p =>
                  isArgumentOf(p, call) && p.node.asInstanceOf[Expression].argumentIndex != query
              )
          )
      case variable: Identifier if !isSink && becomesPlain(variable) => Vector.empty
      case matches: Identifier if asked.exists(isNumberMatched(matches, _)) =>
          parents.filterNot(p => matches.inCall.exists(isArgumentOf(p, _)))
      // what a function does not write holds nothing of its other arguments
      case argument: Expression =>
          argument.inCall.nextOption().fold(parents) { call =>
              if queryOf(call).isDefined || isPlain(call) && !Writers.contains(call.name) ||
                namesFunctionOf(argument, call)
              then
                parents.filterNot(isArgumentOf(_, call))
              else
                parents.filterNot(p =>
                    isArgumentOf(p, call) && p.node != argument &&
                        PhpUnusedParameters.isUnused(p.node.asInstanceOf[Expression], call)
                )
          }
      case _ => parents
    held.filterNot(p => isUnset(p.node, node))
  end without

  /** `settype($x, "integer")` */
  private def becomesPlain(variable: Identifier): Boolean =
      variable.argumentIndex == 1 && variable.inCall.exists(call =>
          call.name == "settype" && call.methodFullName == call.name && isPhp(call) &&
              call.argumentOption(2).flatMap(PhpCallbacks.literal).exists(t =>
                  PlainTypes.contains(t.toLowerCase)
              )
      )

  /** Whether the part of `$m` that is read was matched by `(\d+)`, as `$m[1]` is after
    * `preg_match('/id=(\d+)/', $x, $m)`.
    */
  private def isNumberMatched(matches: Identifier, asked: String): Boolean =
      matches.argumentIndex == 3 && matches.inCall.exists(call =>
          (call.name == "preg_match" || call.name == "preg_match_all" && call.argument.size == 3) &&
              call.methodFullName == call.name && isPhp(call) &&
              call.argumentOption(1).flatMap(PhpCallbacks.literal).exists(pattern =>
                  FieldAsked.elementName(asked).exists(PhpPatterns.isNumberGroup(pattern, _))
              )
      )

  /** Whether nothing of what `call` is given is in its result or is written by it. */
  def onlyTests(call: Call): Boolean = isPlain(call) && !Writers.contains(call.name)

  /** Whether the variable or the property says what function `call` runs, as in `$f($x)` and
    * `($this->f)($x)`. Running it leaves the variable as it is.
    */
  private def namesFunctionOf(value: Expression, call: Call): Boolean =
      isPhp(call) && (value match
        case i: Identifier =>
            i.argumentIndex == 0 && call.name.startsWith("$") && !call.code.contains("->") ||
            PhpCallbacks.of(call).flatMap(PhpCallbacks.functionArgument(call, _)).contains(i)
        case access: Call =>
            access.argumentIndex == 0 && call.dispatchType == DispatchTypes.STATIC_DISPATCH &&
            (access.name == Operators.fieldAccess || access.name == Operators.indexAccess)
        case _ => false
      )

  private def isArgumentOf(parent: PathElement, call: Call): Boolean =
      parent.node match
        case e: Expression => e.inCall.contains(call)
        case _             => false

  /** Whether `variable` was given to `unset` and is then read as `node`. */
  private def isUnset(variable: StoredNode, node: StoredNode): Boolean =
      variable match
        case i: Identifier => isGivenToUnset(i)
        case c: Call
            if c.name == Operators.indexAccess || c.name == Operators.fieldAccess =>
            node match
              case read: Call => read.code == c.code && isGivenToUnset(c)
              case _          => false
        case _ => false

  private def isGivenToUnset(e: Expression): Boolean =
      e.inCall.exists(_.name == Unset) && isPhp(e)
end PhpPlainValues
