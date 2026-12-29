package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

import JsShapes.*
import JsTags.*

/** Angular reactive forms: what a user types arrives through the observables and the values of a
  * form control.
  *
  *   - `valueChanges`, wherever it is read from: delivered to the callbacks of the observable, and
  *     to the call that turns the observable into its value (`toSignal`, `firstValueFrom`,
  *     `lastValueFrom`), also when the observable is kept in a field, combined with others or piped
  *     through operators;
  *   - `value`, `getRawValue()` and `events` of a receiver that is known to be a form control;
  *   - the `valueChanges` of an Apollo query is the answer of a GraphQL request, not a form.
  *
  * `requests` says whether an expression is an HTTP request or made from one.
  */
private[js] final class AngularForms(
  ctx: JsContext,
  di: JsTypeResolver,
  requests: Expression => Boolean
):

  private val FormsPkg  = "@angular/forms"
  private val ApolloPkg = "apollo-angular"

  private val ControlTypes = Set(
    "AbstractControl",
    "FormControl",
    "FormGroup",
    "FormArray",
    "FormRecord",
    "UntypedFormControl",
    "UntypedFormGroup",
    "UntypedFormArray"
  )
  private val BuilderTypes   = Set("FormBuilder", "NonNullableFormBuilder", "UntypedFormBuilder")
  private val BuilderMethods = Set("group", "control", "array", "record")

  /** Operators that add the values of their argument to what the pipe emits. */
  private val JoiningOperators =
      Set(
        "withLatestFrom",
        "combineLatestWith",
        "mergeWith",
        "zipWith",
        "concatWith",
        "raceWith"
      )

  private val SwitchingOperators =
      Set("switchMap", "mergeMap", "concatMap", "exhaustMap", "flatMap")

  private val MaxDepth = 8

  def run(): Unit =
    tagObservables()
    tagValues()
    tagEvents()

  // -----------------------------------------------------------------------------------------
  // What an expression holds
  // -----------------------------------------------------------------------------------------

  private lazy val fieldWrites: Map[(Long, String), List[Expression]] =
      ctx.memberWrites.collect { case (td, field, v: Expression) => (td.id(), field) -> v }
          .groupMap(_._1)(_._2)

  /** What a read may stand for: the values a `this` field is assigned or its getter returns, the
    * values a local is assigned, the branches of a choice and the operand of a cast.
    */
  private def valuesOf(e: Expression): List[Expression] =
      e match
        case fa: Call if fa.name == Operators.fieldAccess =>
            (fieldBase(fa), fieldName(fa)) match
              case (Some(base: Identifier), Some(field)) if base.name == "this" =>
                  enclosingTypeDecl(fa.method).toList.flatMap(lineage).flatMap { td =>
                      fieldWrites.getOrElse((td.id(), field), Nil) ++
                          classMethods(td)
                              .filter(m => m.name == field && m.code.startsWith("get "))
                              .flatMap(DataLinkBridge.returnedValues)
                  }
              case _ => Nil
        case id: Identifier if id.name != "this" =>
            JsIndexes.assignedValues(id.method, id.name) match
              case Nil =>
                  val outer = JsValues.origin(id)
                  if outer.id() == id.id() then Nil else List(outer)
              case values => values
        case c: Call if c.name == Operators.conditional =>
            c.argument.filter(_.argumentIndex >= 2).l
        case c: Call if c.name == Operators.logicalOr || c.name == "<operator>.nullishCoalescing" =>
            c.argument.l
        case c: Call if c.name == Operators.cast || c.name == "<operator>.notNullAssert" =>
            c.argument.l.lastOption.toList
        case _ => Nil

  private def typed(e: Expression, names: Set[String]): Boolean =
      di.typeOf(e).exists(t => names.exists(t.is(_, FormsPkg)))

  private val NewClass = """(?s)^new\s+([A-Za-z_$][\w$]*)\s*(?:<.*?>)?\s*\(.*""".r

  /** `new FormGroup({...})`, with the class bound by an import of `@angular/forms`. */
  private def isConstructed(e: Expression): Boolean =
      e.code match
        case NewClass(name) =>
            val file = e match
              case n: CfgNode => n.method.filename
            ControlTypes.exists(t => ctx.modules.localNamesOf(file, FormsPkg, t).contains(name))
        case _ => false

  /** One answer per expression and question; an expression being decided answers no, which ends the
    * cycles of a field assigned from itself.
    */
  private final class Question(ask: (Expression, Int) => Boolean):
    private val answers = mutable.HashMap.empty[Long, Boolean]
    def apply(e: Expression, depth: Int = MaxDepth): Boolean =
      val expr = unwrap(e)
      answers.get(expr.id()) match
        case Some(known)        => known
        case None if depth <= 0 => false
        case None =>
            answers.update(expr.id(), false)
            val answer = ask(expr, depth - 1)
            answers.update(expr.id(), answer)
            answer

  private val isBuilder: Question = Question { (e, depth) =>
      typed(e, BuilderTypes) || (e match
        case fa: Call if fieldName(fa).contains("nonNullable") =>
            fieldBase(fa).exists(isBuilder(_, depth))
        case _ => false
      )
  }

  /** A `FormControl`, `FormGroup` or `FormArray`. */
  private val isControl: Question = Question { (e, depth) =>
      typed(e, ControlTypes) || isConstructed(e) || (e match
        case c: Call
            if c.name == Operators.fieldAccess || c.name == Operators.indexAccess =>
            c.argumentOption(1).exists(isControls(_, depth)) ||
            valuesOf(c).exists(isControl(_, depth))
        case c: Call if c.name == "get" || c.name == "at" =>
            receiverOf(c).exists(isControl(_, depth))
        case c: Call if BuilderMethods.contains(c.name) =>
            receiverOf(c).exists(isBuilder(_, depth))
        case other => valuesOf(other).exists(isControl(_, depth))
      )
  }

  /** The `controls` of a group or an array. */
  private val isControls: Question = Question { (e, depth) =>
      e match
        case fa: Call if fieldName(fa).contains("controls") =>
            // also a getter or a field of the class that is itself called `controls`
            fieldBase(fa).exists(isControl(_, depth)) || valuesOf(fa).exists(isControls(_, depth))
        case other => valuesOf(other).exists(isControls(_, depth))
  }

  // -----------------------------------------------------------------------------------------
  // Apollo
  // -----------------------------------------------------------------------------------------

  private val isQueryRef: Question = Question { (e, depth) =>
      di.typeOf(e).exists(_.is("QueryRef", ApolloPkg)) || (e match
        case c: Call if callName(c) == "watchQuery" => true
        // `this.heroesGQL.watch()`: a generated service that extends Apollo's `Query`
        case c: Call if callName(c) == "watch" =>
            receiverOf(c).flatMap(di.typeOf).exists(t => t.isProject && isApolloQuery(t.name))
        case other => valuesOf(other).exists(isQueryRef(_, depth))
      )
  }

  private def isApolloQuery(className: String): Boolean =
      ctx.cpg.typeDecl.nameExact(className).internal.exists(td =>
          td.inheritsFromTypeFullName.exists(_.matches("(?s)(.*[.:])?Query(<.*)?")) &&
              ctx.modules.importsAny(td.filename, Seq(ApolloPkg))
      )

  /** `valueChanges` of a query: what the server answered. */
  private def isQueryAnswer(read: Expression): Boolean =
      unwrap(read) match
        case fa: Call if fieldName(fa).contains("valueChanges") =>
            fieldBase(fa).exists(isQueryRef(_))
        case _ => false

  // -----------------------------------------------------------------------------------------
  // Observables
  // -----------------------------------------------------------------------------------------

  /** An observable that emits what a user typed. */
  private val emitsForm: Question = Question { (e, depth) =>
      e match
        case c: Call if c.name == "pipe" => pipeEmits(c, depth)
        case c: Call if c.name == Operators.fieldAccess =>
            if fieldName(c).contains("valueChanges") then !isQueryAnswer(c)
            else valuesOf(c).exists(emitsForm(_, depth))
        case c: Call if isCombinator(c) =>
            c.argument.filter(_.argumentIndex >= 1).l.flatMap(members).exists(emitsForm(_, depth))
        case other => valuesOf(other).exists(emitsForm(_, depth))
  }

  private def isCombinator(c: Call): Boolean =
      JsValues.Combinators.contains(c.name) &&
          c.receiver.headOption.flatMap(memberPath).forall(_ == List(c.name))

  /** `_tmp_0.push(x)`, which the frontend writes for the elements of an array literal. */
  private val ArrayPush = """(?s)_tmp_\d+\.push\(.*""".r

  /** The observables of `[a, b]` or `{ a, b }`, which are lowered to a block of pushes or property
    * writes, else the argument itself.
    */
  private def members(argument: Expression): List[Expression] =
      argument match
        case b: Block =>
            b.astChildren.isCall.l.flatMap { c =>
                if c.name == Operators.assignment then
                  c.argumentOption(1) match
                    case Some(t: Call) if t.name == Operators.fieldAccess =>
                        c.argumentOption(2).toList
                    case _ => Nil
                else if ArrayPush.matches(c.code) then
                  c.argument.filter(_.argumentIndex >= 1).l
                else Nil
            }
        case other => List(other)

  private def pipeEmits(pipe: Call, depth: Int): Boolean =
    var form = receiverOf(pipe).exists(emitsForm(_, depth))
    pipe.argument.filter(_.argumentIndex >= 1).l.sortBy(_.argumentIndex).foreach {
        case op: Call if JoiningOperators.contains(op.name) =>
            form ||= op.argument.filter(_.argumentIndex >= 1).l.flatMap(members)
                .exists(emitsForm(_, depth))
        case op: Call if form && JsValues.ReplacingOperators.contains(op.name) =>
            form = JsValues.returnsDerived(op) && !answersRequest(op)
        case _ =>
    }
    form

  /** `switchMap((t) => t ? this.http.get(...) : of(''))`: what comes out is the answer of a
    * request, or a constant where no request was made.
    */
  private def answersRequest(op: Call): Boolean =
      SwitchingOperators.contains(op.name) && {
          val returned = op.argument.filter(_.argumentIndex >= 1).l.flatMap(callbacksIn(_))
              .flatMap(DataLinkBridge.returnedValues)
              .flatMap(branches)
          def isAnswer(e: Expression) = requests(e) || isQueryAnswer(JsValues.origin(e))
          returned.exists(isAnswer) && returned.forall(r => isAnswer(r) || isFixed(r))
      }

  private def branches(e: Expression): List[Expression] =
      unwrap(e) match
        case c: Call if c.name == Operators.conditional =>
            c.argument.filter(_.argumentIndex >= 2).l.flatMap(branches)
        case other => List(other)

  /** `of('')`, `EMPTY`, `null`. */
  private def isFixed(e: Expression): Boolean =
      e match
        case id: Identifier => id.name == "EMPTY" || id.name == "NEVER" || id.name == "undefined"
        case c: Call if c.name == "of" =>
            c.argument.filter(_.argumentIndex >= 1).forall(isConstantExpr)
        case other => isConstantExpr(other)

  private def tagObservables(): Unit =
    val (answers, changes) = ctx.fieldAccessesOf("valueChanges").partition(isQueryAnswer(_))
    answers.foreach(a =>
        ctx.tagger.tagVia(JsValues.consumersOf(a).iterator, INGRESS, a)
    )
    changes.foreach(c => ctx.tagger.tag(JsValues.consumersOf(c).iterator, INPUT))

    // the callbacks of an observable made from a form: a field holding one, a combination
    val made = ctx.fieldAccesses.filter(fa =>
        fieldBase(fa).exists(_.code == "this") && !fieldName(fa).contains("valueChanges") &&
            !isAssignmentTarget(fa) && isObserved(fa) && emitsForm(fa)
    ) ++ JsValues.Combinators.toList
        .flatMap(JsIndexes.callsNamed(ctx.cpg.graph, _))
        .filter(emitsForm(_)) ++
        JoiningOperators.toList
            .flatMap(JsIndexes.callsNamed(ctx.cpg.graph, _))
            .flatMap(_.astParent match
              case pipe: Call if pipe.name == "pipe" && emitsForm(pipe) => Some(pipe)
              case _                                                    => None
            )
    made.foreach(o => ctx.tagger.tagFormValue(JsValues.consumersOf(o).iterator))

    AngularForms.conversions(ctx).foreach { c =>
        c.argument.filter(_.argumentIndex == 1).l.foreach { observable =>
            // The observables are tagged, not the conversion or an operator: a tagged call is the
            // source of every flow through it, which would hide what else it is handed, such as
            // the `initialValue` of `toSignal` or the `startWith` of a pipe.
            if isQueryAnswer(JsValues.origin(observable)) then
              ctx.tagger.tagVia(Iterator(observable), INGRESS, observable)
            else
              if emitsForm(observable) then ctx.tagger.tagFormValue(formSources(observable))
              // `switchMap((t) => t ? this.http.get(...) : of(''))`, which tagHttp does not see
              if !ctx.tagger.has(c.id(), INGRESS) then
                answeringOperators(observable).foreach(op =>
                    ctx.tagger.tagVia(Iterator(op), INGRESS, op)
                )
        }
    }
  end tagObservables

  /** The reads inside an observable that emits what a user typed which bring that text in. */
  private def formSources(observable: Expression, depth: Int = MaxDepth): List[Expression] =
    val e = unwrap(observable)
    if depth <= 0 || !emitsForm(e) then Nil
    else
      e match
        case c: Call if c.name == "pipe" =>
            receiverOf(c).toList.flatMap(formSources(_, depth - 1)) ++
                c.argument.filter(_.argumentIndex >= 1).isCall
                    .filter(op => JoiningOperators.contains(op.name)).l
                    .flatMap(_.argument.filter(_.argumentIndex >= 1).l.flatMap(members))
                    .flatMap(formSources(_, depth - 1))
        case c: Call if isCombinator(c) =>
            c.argument.filter(_.argumentIndex >= 1).l.flatMap(members)
                .flatMap(formSources(_, depth - 1))
        case other => List(other)

  /** The `switchMap` and like operators of a pipe whose values are the answers of requests. */
  private def answeringOperators(observable: Expression): List[Call] =
      JsValues.origin(observable) match
        case c: Call if c.name == "pipe" =>
            c.argument.filter(_.argumentIndex >= 1).isCall.filter(answersRequest).l
        case _ => Nil

  /** `this.changes$.subscribe(...)`, `this.changes$.pipe(...)`. */
  private def isObserved(read: Call): Boolean =
      read.astParent match
        case c: Call =>
            c.name == Operators.fieldAccess &&
            fieldName(c).exists(n => n == "subscribe" || n == "pipe") ||
            c.name == Operators.assignment && c.argumentOption(2).exists(_.id() == read.id()) &&
            c.astParent.isInstanceOf[Call]
        case _ => false

  // -----------------------------------------------------------------------------------------
  // Values
  // -----------------------------------------------------------------------------------------

  private def tagValues(): Unit =
    val values = ctx.fieldAccessesOf("value").filter(fa =>
        !isAssignmentTarget(fa) && fieldBase(fa).exists(isControl(_))
    )
    ctx.tagger.tagFormValue(readChains(values))
    val raw = JsIndexes.callsNamed(ctx.cpg.graph, "getRawValue")
        .filter(c => receiverOf(c).exists(isControl(_)))
    ctx.tagger.tagFormValue(readChains(raw))

  /** `control.events` carries what was typed in the `value` of its `ValueChangeEvent`; its other
    * events hold a status or a flag, so only the reads of `value` off an event are sources.
    */
  private def tagEvents(): Unit =
      ctx.fieldAccessesOf("events").filter(fa => fieldBase(fa).exists(isControl(_))).foreach {
          events =>
            val params = JsValues.consumersOf(events)
            params.foreach(p => ctx.tagger.tagFormValue(readChains(valueReads(p))))
            // `events.pipe(map((e) => e.value))`
            events.method.call.nameExact("pipe").l
                .filter(pipe =>
                    receiverOf(pipe).exists(r => JsValues.origin(r).id() == events.id())
                )
                .filter(pipe =>
                    JsValues.pipeOperators(pipe).filter(_.name == "map")
                        .flatMap(_.argument.l.flatMap(callbacksIn(_)))
                        .exists(cb => firstParam(cb).exists(valueReads(_).nonEmpty))
                )
                .foreach { pipe =>
                    if AngularForms.conversions(ctx).exists(
                        _.argument.filter(_.argumentIndex == 1)
                            .exists(a => JsValues.origin(a).id() == pipe.id())
                      )
                    then ctx.tagger.tagFormValue(Iterator(events))
                }
      }

  private def valueReads(event: MethodParameterIn): List[Call] =
      event.method.ast.isCall.nameExact(Operators.fieldAccess)
          .filter(fa =>
              fieldName(fa).contains("value") && fieldBase(fa).exists(_.code == event.name)
          )
          .l
end AngularForms

private[js] object AngularForms:

  private val Conversions = Seq(
    "toSignal"       -> "@angular/core",
    "firstValueFrom" -> "rxjs",
    "lastValueFrom"  -> "rxjs"
  )

  /** The calls that turn an observable into its value, also under the name an import gives them. */
  def conversions(ctx: JsContext): List[Call] =
      ctx.memo("angular.conversions") {
          Conversions.toList.flatMap { (exported, pkg) =>
            val renamed = ctx.modules.imports
                .filter(i =>
                    i.imported == exported && i.local != exported && i.packageName.contains(pkg)
                )
            JsIndexes.callsNamed(ctx.cpg.graph, exported) ++ renamed.flatMap(i =>
                JsIndexes.callsNamed(ctx.cpg.graph, i.local).filter(_.method.filename == i.file)
            )
          }
      }
end AngularForms
