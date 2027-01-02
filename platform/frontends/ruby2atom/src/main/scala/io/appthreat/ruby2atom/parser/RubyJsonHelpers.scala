package io.appthreat.ruby2atom.parser

import io.appthreat.ruby2atom.astcreation.RubyIntermediateAst.{
    AllowedTypeDeclarationChild,
    ArrayLiteral,
    ClassFieldIdentifier,
    DefaultMultipleAssignment,
    ElsIfClause,
    ElseClause,
    IfExpression,
    IndexAccess,
    LiteralExpr,
    FieldsDeclaration,
    MemberAccess,
    MethodDeclaration,
    MultipleAssignment,
    OperatorAssignment,
    ProcedureDeclaration,
    RubyExpression,
    RubyFieldIdentifier,
    SelfIdentifier,
    SimpleCall,
    SimpleIdentifier,
    SingleAssignment,
    SingletonClassDeclaration,
    SingletonMethodDeclaration,
    SplattingRubyNode,
    StatementList,
    StaticLiteral,
    UnlessExpression,
    TextSpan,
    TypeDeclBodyCall,
    UnaryExpression
}
import io.appthreat.ruby2atom.passes.Defines
import io.appthreat.ruby2atom.passes.Defines.getBuiltInType
import upickle.core.*
import upickle.default.*

object RubyJsonHelpers:

  implicit class JsonObjHelper(o: ujson.Obj):

    def toTextSpan: TextSpan =
      val metaData =
          if o.obj.contains(ParserKeys.MetaData) then read[MetaData](o(ParserKeys.MetaData))
          else read[MetaData](o)

      val offset = Option(metaData.offsetStart) -> Option(metaData.offsetEnd) match
        case (Some(start), Some(end)) => Option(start -> end)
        case _                        => None

      TextSpan(
        line = Option(metaData.lineNumber).filterNot(_ == -1),
        column = Option(metaData.columnNumber).filterNot(_ == -1),
        lineEnd = Option(metaData.lineNumberEnd).filterNot(_ == -1),
        columnEnd = Option(metaData.columnNumberEnd).filterNot(_ == -1),
        offset = offset,
        // the parser gives no code for a node that is not written, as the `Encoding` of `__ENCODING__`
        text = Option(metaData.code).getOrElse("")
      )

    def visitOption(key: String)(implicit
      visit: ujson.Value => RubyExpression
    ): Option[RubyExpression] =
        if contains(key) then Option(visit(o(key))) else None

    def visitArray(key: String)(implicit
      visit: ujson.Value => RubyExpression
    ): List[RubyExpression] =
        o(key).arr.map(visit).toList

    /** The raw JSON object stored under `key`, if it is present and is an object. Unlike
      * `o(key).asInstanceOf[ujson.Obj]`, a missing or non-object value yields `None` instead of
      * throwing and costing the whole file. (Not named `objOpt`: ujson.Value already defines a
      * nullary `objOpt` and `obj.objOpt(key)` would silently degrade to `LinkedHashMap.apply`.)
      */
    def getAsObj(key: String): Option[ujson.Obj] = o.obj.get(key) match
      case Some(x: ujson.Obj) => Some(x)
      case _                  => None

    /** The string stored under `key`, if it is present and is a string. */
    def getAsString(key: String): Option[String] = o.obj.get(key) match
      case Some(ujson.Str(x)) => Some(x)
      case _                  => None

    /** The boolean stored under `key`, if it is present and is a boolean. */
    def getAsBool(key: String): Option[Boolean] = o.obj.get(key) match
      case Some(ujson.Bool(x)) => Some(x)
      case _                   => None

    def contains(key: String): Boolean = o.obj.get(key).exists(x => x != null && x != ujson.Null)
  end JsonObjHelper

  protected def nilLiteral(span: TextSpan): StaticLiteral =
      StaticLiteral(getBuiltInType(Defines.NilClass))(span.spanStart("nil"))

  def createClassBodyAndFields(
    obj: ujson.Obj
  )(implicit
    visit: ujson.Value => RubyExpression
  ): (StatementList, List[RubyExpression & RubyFieldIdentifier]) =

    def bodyMethod(fieldStatements: List[RubyExpression]): MethodDeclaration =
      val body = fieldStatements
          .map {
              case field: SimpleIdentifier =>
                  val assignmentSpan = field.span.spanStart(s"${field.span.text} = nil")
                  SingleAssignment(ClassFieldIdentifier()(field.span), "=", nilLiteral(field.span))(
                    assignmentSpan
                  )
              case field: RubyFieldIdentifier =>
                  val assignmentSpan = field.span.spanStart(s"${field.span.text} = nil")
                  SingleAssignment(field, "=", nilLiteral(field.span))(assignmentSpan)
              case assignment @ SingleAssignment(_: RubyFieldIdentifier, _, _) => assignment
              case assignment @ SingleAssignment(lhs: SimpleIdentifier, _, _) =>
                  assignment.copy(lhs = ClassFieldIdentifier()(lhs.span))(assignment.span)
              case otherExpr => otherExpr
          }
          .distinctBy {
              case _ @SingleAssignment(lhs: RubyFieldIdentifier, _, _) => lhs.text
              case x                                                   => x
          }

      MethodDeclaration(
        Defines.TypeDeclBody,
        Nil,
        StatementList(body)(obj.toTextSpan.spanStart(s"(...)"))
      )(
        obj.toTextSpan.spanStart(s"def <body>; (...); end")
      )
    end bodyMethod

    /** @param expr
      *   An expression that is a direct child to a class or module.
      * @return
      *   true if the expression constitutes field-related behaviour, false if otherwise.
      */
    def isFieldStmt(expr: RubyExpression): Boolean =
        expr match
          case _: SingleAssignment    => true
          case _: SimpleIdentifier    => true
          case _: RubyFieldIdentifier => true
          case _                      => false

    /** @param expr
      *   An expression that is a direct child to a class or module.
      * @return
      *   true if the expression is a Splatting Field Declaration (`attr_x(*foo)`), false otherwise.
      */
    def isSplattingField(expr: RubyExpression): Boolean =
        expr match
          case x: FieldsDeclaration if x.isSplattingFieldDecl => true
          case _: AllowedTypeDeclarationChild                 => false
          case _                                              => false

    /** Extracts a field from the expression.
      * @param expr
      *   An expression that is a direct child to a class or module.
      */
    def getFields(
      expr: RubyExpression,
      typeDeclChildStatements: Boolean = true
    ): List[RubyExpression & RubyFieldIdentifier] =
        expr match
          case field: SimpleIdentifier if typeDeclChildStatements =>
              ClassFieldIdentifier()(field.span) :: Nil
          case field: RubyFieldIdentifier if typeDeclChildStatements => field :: Nil
          case _ @SingleAssignment(lhs: RubyFieldIdentifier, _, _)   => lhs :: Nil
          case _ @SingleAssignment(lhs: SimpleIdentifier, _, _) if typeDeclChildStatements =>
              ClassFieldIdentifier()(lhs.span) :: Nil
          case proc: ProcedureDeclaration => getFields(proc.body, false)
          case _ @StatementList(stmts) =>
              stmts.flatMap(x => getFields(x, typeDeclChildStatements)).distinctBy(_.text)
          case _ => Nil

    /** Attempts to evaluate and parse the collection associated with the splattingField, generating
      * FieldDeclarations for each of the elements.
      * @param fieldStmts
      *   List of all the field statements
      * @param splattingFields
      *   List of splatting fields
      * @return
      *   List of:
      *   - Some(_) => if splattingField either is evaluated to a list of FieldDeclarations,
      *     otherwise a SimpleCall
      *   - None => if splattingField cannot be evaluated to either FieldsDeclaration or SimpleCall
      */
    def lowerSplattingFieldDecl(
      fieldStmts: List[RubyExpression],
      splattingFields: List[RubyExpression]
    ): List[Option[RubyExpression]] =
        splattingFields.flatMap {
            case x @ FieldsDeclaration(fieldName :: Nil, accessType, _)
                if fieldName.isInstanceOf[SplattingRubyNode] =>
                fieldStmts.map {
                    case _ @SingleAssignment(lhs: SimpleIdentifier, _, rhs: MemberAccess)
                        if rhs.memberName == "freeze" && lhs.span.text == fieldName.span.text
                            .stripPrefix("*") =>
                        rhs.target match
                          case y: ArrayLiteral =>
                              Some(FieldsDeclaration(y.elements, accessType)(x.span))
                          case _ => None
                    case _ @SingleAssignment(_: SimpleIdentifier, _, rhs: ArrayLiteral) =>
                        Some(FieldsDeclaration(rhs.elements, accessType)(x.span))
                    case _ =>
                        Some(
                          SimpleCall(
                            SimpleIdentifier()(x.span.spanStart(accessType)),
                            List(fieldName)
                          )(
                            x.span.spanStart(s"$accessType(${fieldName.span.text})")
                          )
                        )
                }
            case _ => None
        }

    obj.visitOption(ParserKeys.Body).map(lowerSingletonClassDecls) match
      case Some(stmtList @ StatementList(expression :: Nil))
          if expression.isInstanceOf[AllowedTypeDeclarationChild] =>
          if isSplattingField(expression) then
            val splattingField = expression.asInstanceOf[FieldsDeclaration]
            splattingField.fieldNames.headOption match
              case Some(splattingFieldName) =>
                  val nonExpandedSplattingFieldCall =
                      SimpleCall(
                        SimpleIdentifier()(expression.span.spanStart(splattingField.accessType)),
                        List(splattingFieldName)
                      )(expression.span.spanStart(
                        s"${splattingField.accessType}(${splattingFieldName.span.text})"
                      ))
                  (
                    StatementList(bodyMethod(List(nonExpandedSplattingFieldCall)) :: Nil)(
                      stmtList.span
                    ),
                    getFields(expression)
                  )
              case None =>
                  (
                    StatementList(bodyMethod(Nil) :: expression :: Nil)(stmtList.span),
                    getFields(expression)
                  )
            end match
          else
            (
              StatementList(bodyMethod(Nil) :: expression :: Nil)(stmtList.span),
              getFields(expression)
            )
      case Some(stmtList @ StatementList(expression :: Nil)) if isFieldStmt(expression) =>
          (
            StatementList(bodyMethod(expression :: Nil) :: Nil)(stmtList.span),
            getFields(expression)
          )
      case Some(stmtList: StatementList) =>
          val (fieldStmts, otherStmts) = stmtList.statements.partition(isFieldStmt)
          val (typeDeclStmts, bodyStmts) =
              otherStmts.partition(_.isInstanceOf[AllowedTypeDeclarationChild])
          val (splattingFields, otherTypeDeclStmts) = typeDeclStmts.partition(isSplattingField)
          val (expandedSplattingFields, nonExpandedSplattingFieldsCalls) =
              lowerSplattingFieldDecl(fieldStmts, splattingFields)
                  .filter(_.isDefined)
                  .map(_.get)
                  .partition(_.isInstanceOf[FieldsDeclaration])

          val fields =
              (fieldStmts.flatMap(x => getFields(x)) ++ otherTypeDeclStmts.flatMap(x =>
                  getFields(x)
              ) ++ bodyStmts.flatMap(constantsAssignedIn).map(c => ClassFieldIdentifier()(c.span)))
                  .distinctBy(_.text)
          val body = stmtList.copy(statements =
              bodyMethod(
                fieldStmts ++ otherTypeDeclStmts.flatMap(x =>
                    getFields(x)
                ) ++ bodyStmts ++ nonExpandedSplattingFieldsCalls
              ) +: (otherTypeDeclStmts ++ expandedSplattingFields)
          )(stmtList.span)

          (body, fields)
      case None => (StatementList(bodyMethod(Nil) :: Nil)(obj.toTextSpan.spanStart("<empty>")), Nil)
    end match
  end createClassBodyAndFields

  /** The constants that a statement of a class body assigns in another way than by `A = x`: `A ||=
    * x`, `A, B = x, y` and `A = x unless defined?(A)`.
    */
  def constantsAssignedIn(stmt: RubyExpression): List[SimpleIdentifier] = stmt match
    case SingleAssignment(name: SimpleIdentifier, _, _)   => List(name).filter(isConstant)
    case OperatorAssignment(name: SimpleIdentifier, _, _) => List(name).filter(isConstant)
    case multiple: MultipleAssignment      => multiple.assignments.flatMap(constantsAssignedIn)
    case StatementList(stmts)              => stmts.flatMap(constantsAssignedIn)
    case IfExpression(_, body, more, last) => (body :: more ++ last).flatMap(constantsAssignedIn)
    case ElsIfClause(_, body)              => constantsAssignedIn(body)
    case ElseClause(body)                  => constantsAssignedIn(body)
    case UnlessExpression(_, body, last)   => (body :: last.toList).flatMap(constantsAssignedIn)
    case _                                 => Nil

  private def isConstant(name: SimpleIdentifier): Boolean = name.text.headOption.exists(_.isUpper)

  def createBodyMemberCall(name: String, textSpan: TextSpan): TypeDeclBodyCall =
      TypeDeclBodyCall(
        MemberAccess(SelfIdentifier()(textSpan.spanStart(Defines.Self)), "::", name)(
          textSpan.spanStart(s"${Defines.Self}::$name")
        ),
        name
      )(textSpan.spanStart(s"${Defines.Self}::$name::${Defines.TypeDeclBody}"))

  def getParts(memberAccess: MemberAccess): List[String] =
      memberAccess.target match
        case targetMemberAccess: MemberAccess =>
            getParts(targetMemberAccess) :+ memberAccess.memberName
        case expr => expr.text :: memberAccess.memberName :: Nil

  /** The variable that counts the elements a `for` loop has gone through. */
  val ForIndexName = "_idx_"

  /** Lowers `a, (b, *c), h[:d] = value` to one assignment for each target. Ruby evaluates the right
    * side once and before it assigns anything, so a value that several targets take a part of, or
    * that is assigned to one of them first, goes through a variable of its own.
    */
  def lowerMultipleAssignment(
    span: TextSpan,
    targets: List[RubyExpression],
    value: RubyExpression,
    freshName: () => String
  ): RubyExpression =

    def assign(target: RubyExpression, value: RubyExpression): SingleAssignment =
        SingleAssignment(target, "=", value)(span.spanStart(s"${target.text} = ${value.text}"))

    def nil: RubyExpression = StaticLiteral(getBuiltInType(Defines.NilClass))(span.spanStart("nil"))

    def held(value: RubyExpression): (RubyExpression, List[SingleAssignment]) =
      val name = SimpleIdentifier()(span.spanStart(freshName()))
      name -> List(assign(name, value))

    def element(whole: RubyExpression, index: Int): RubyExpression =
        IndexAccess(
          whole,
          StaticLiteral(getBuiltInType(Defines.Integer))(span.spanStart(index.toString)) :: Nil
        )(span.spanStart(s"${whole.text}[$index]"))

    def one(target: RubyExpression, value: RubyExpression): List[SingleAssignment] = target match
      case SplattingRubyNode(name)   => assign(name, value) :: Nil
      case ArrayLiteral(elements, _) => all(elements, value)
      case _                         => assign(target, value) :: Nil

    /** The targets before a `*rest` take the first elements, those after it the last ones. */
    def takeApart(targets: List[RubyExpression], whole: RubyExpression): List[SingleAssignment] =
      val rest = targets.indexWhere(_.isInstanceOf[SplattingRubyNode])
      targets.zipWithIndex.flatMap {
          case (target: SplattingRubyNode, _)        => one(target, whole)
          case (target, i) if rest == -1 || i < rest => one(target, element(whole, i))
          case (target, i) => one(target, element(whole, i - targets.size))
      }

    def all(targets: List[RubyExpression], value: RubyExpression): List[SingleAssignment] =
        value match
          case ArrayLiteral(values, None) if !values.exists(_.isInstanceOf[SplattingRubyNode]) =>
              val rest = targets.indexWhere(_.isInstanceOf[SplattingRubyNode])
              val paired =
                  if rest == -1 then targets.zipAll(values, nil, nil).take(targets.size)
                  else
                    val after    = targets.size - rest - 1
                    val (a, b)   = values.splitAt(rest)
                    val (mid, c) = b.splitAt(math.max(0, b.size - after))
                    val slice = ArrayLiteral(mid)(
                      span.spanStart(mid.map(_.text).mkString("[", ", ", "]"))
                    )
                    targets.take(rest).zipAll(a, nil, nil).take(rest) ++
                        ((targets(rest) -> slice) ::
                            targets.drop(rest + 1).zipAll(c, nil, nil).take(after))
              val isIndependent = paired.size < 2 || paired.forall((_, v) =>
                  v.isInstanceOf[LiteralExpr]
              ) || {
                  val written = paired.map((t, _) => t.text).toSet
                  paired.drop(1).forall((_, v) => !written.exists(mentions(v.span.text, _)))
              }
              if isIndependent then paired.flatMap(one)
              else
                val (names, before) = paired.map((_, v) => held(v)).unzip
                before.flatten ++ paired.map(_._1).zip(names).flatMap(one)
          case SplattingRubyNode(whole) if !targets.sizeIs.==(1) => fromOne(targets, whole)
          case _                                                 => fromOne(targets, value)

    def fromOne(targets: List[RubyExpression], whole: RubyExpression): List[SingleAssignment] =
        whole match
          case name: SimpleIdentifier if !targets.exists(t => mentions(t.text, name.text)) =>
              takeApart(targets, name)
          case _ =>
              val (name, before) = held(whole)
              before ++ takeApart(targets, name)

    DefaultMultipleAssignment(all(targets, value))(span)
  end lowerMultipleAssignment

  /** Whether `name` stands in the code `text` as a word of its own. */
  private def mentions(text: String, name: String): Boolean =
    def isWord(c: Char) = Character.isLetterOrDigit(c) || c == '_' || c == '@' || c == '$'
    Iterator.iterate(text.indexOf(name))(i => text.indexOf(name, i + 1)).takeWhile(_ >= 0).exists {
        i =>
            (i == 0 || !isWord(text(i - 1))) &&
            (i + name.length >= text.length || !isWord(text(i + name.length)))
    }

  def infinityUpperBound(obj: ujson.Obj): MemberAccess =
      MemberAccess(
        SimpleIdentifier(Option(getBuiltInType(Defines.Float)))(obj.toTextSpan.spanStart("Float")),
        "::",
        "INFINITY"
      )(obj.toTextSpan.spanStart("Float::INFINITY"))

  def infinityLowerBound(obj: ujson.Obj): UnaryExpression =
      UnaryExpression(
        "-",
        MemberAccess(
          SimpleIdentifier(Option(getBuiltInType(Defines.Float)))(
            obj.toTextSpan.spanStart("Float")
          ),
          "::",
          "INFINITY"
        )(obj.toTextSpan.spanStart("Float::INFINITY"))
      )(obj.toTextSpan.spanStart("-Float::INFINITY"))

  def lowerSingletonClassDecls(classBody: RubyExpression): StatementList =
    val loweredStmts = classBody match
      case x: StatementList => lowerSingletonClassDeclarations(x)
      case x                => lowerSingletonClassDeclarations(StatementList(List(x))(x.span))

    val stmts = loweredStmts match
      case StatementList(stmts) => stmts
      case x                    => List(x)

    StatementList(stmts)(classBody.span)

  private def lowerSingletonClassDeclarations(classBody: RubyExpression): RubyExpression =
      classBody match
        case stmtList: StatementList =>
            StatementList(stmtList.statements.flatMap {
                case _ @SingletonClassDeclaration(
                      _,
                      baseClass: Some[RubyExpression],
                      body: StatementList,
                      _
                    ) =>
                    body.statements.map {
                        case method @ MethodDeclaration(methodName, parameters, body) =>
                            SingletonMethodDeclaration(baseClass.get, methodName, parameters, body)(
                              method.span
                            )
                        case fields: FieldsDeclaration =>
                            fields.copy(isInSingletonClass = true)(fields.span)
                        case nonMethodStatement => nonMethodStatement
                    }
                case nonStmtListBody => nonStmtListBody :: Nil
            })(stmtList.span)
        case nonStmtList => nonStmtList

  private case class MetaData(
    code: String,
    @upickle.implicits.key("start_line") lineNumber: Integer,
    @upickle.implicits.key("start_column") columnNumber: Integer,
    @upickle.implicits.key("end_line") lineNumberEnd: Integer,
    @upickle.implicits.key("end_column") columnNumberEnd: Integer,
    @upickle.implicits.key("offset_start") offsetStart: Integer,
    @upickle.implicits.key("offset_end") offsetEnd: Integer
  ) derives ReadWriter
end RubyJsonHelpers
