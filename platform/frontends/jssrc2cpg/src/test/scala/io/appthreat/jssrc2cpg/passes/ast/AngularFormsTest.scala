package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.x2cpg.passes.taggers.ChennaiTagsPass
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import io.shiftleft.semanticcpg.language.*

/** What a user types into an Angular reactive form, and what only looks like it. */
class AngularFormsTest extends DataFlowCodeToCpgSuite:

  private val imports =
      """
      |import { Component, computed, inject } from '@angular/core';
      |import { toSignal } from '@angular/core/rxjs-interop';
      |import { FormControl, FormGroup, FormBuilder, NonNullableFormBuilder, UntypedFormGroup, ValueChangeEvent } from '@angular/forms';
      |import { DomSanitizer } from '@angular/platform-browser';
      |import { HttpClient } from '@angular/common/http';
      |import { firstValueFrom, merge, combineLatest, withLatestFrom, switchMap, filter, map, of } from 'rxjs';
      |""".stripMargin

  /** A component with a sink `bypassSecurityTrustHtml` in each method the test names. */
  private def component(members: String, extra: String = ""): Cpg =
    val cpg = code(
      imports + extra +
          s"""
      |@Component({ selector: 'f', template: '' })
      |export class F {
      |  s = inject(DomSanitizer);
      |  http = inject(HttpClient);
      |  fb = inject(FormBuilder);
      |  a = new FormControl('');
      |  b = new FormControl('');
      |  g = this.fb.group({ x: [''] });
      |$members
      |}
      |""".stripMargin,
      "f.component.ts"
    )
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def tagged(cpg: Cpg, tag: String): List[CfgNode] =
      cpg.tag.nameExact(tag)._taggedByIn.collectAll[CfgNode].l

  /** The methods whose sink a source of kind `tag` reaches. */
  private def reached(cpg: Cpg, tag: String = "framework-input"): Set[String] =
    def sources = tagged(cpg, tag)
    cpg.call.nameExact("bypassSecurityTrustHtml").l
        .filter(sink => Iterator(sink).reachableByFlows(sources.iterator).nonEmpty)
        .map(_.method.name)
        .toSet

  private def sink(name: String, value: String) =
      s"  $name() { this.s.bypassSecurityTrustHtml($value); }"

  "valueChanges" should {
      "be followed into toSignal through pipes, fields, getters and combinations" in {
          val cpg = component(
            Seq(
              "  changes$ = this.a.valueChanges;",
              "  get both$() { return merge(this.a.valueChanges, this.b.valueChanges); }",
              "  kept = toSignal(this.changes$);",
              "  merged = toSignal(merge(this.a.valueChanges, this.b.valueChanges));",
              "  listed = toSignal(combineLatest([this.a.valueChanges, this.b.valueChanges]));",
              "  named = toSignal(combineLatest({ one: this.a.valueChanges }));",
              "  got = toSignal(this.both$);",
              "  joined = toSignal(this.http.get('/n').pipe(withLatestFrom(this.a.valueChanges)));",
              sink("keptSink", "this.kept()"),
              sink("mergedSink", "this.merged()"),
              sink("listedSink", "this.listed()"),
              sink("namedSink", "this.named()"),
              sink("gotSink", "this.got()"),
              sink("joinedSink", "this.joined()")
            ).mkString("\n")
          )
          reached(cpg) shouldBe Set("keptSink", "mergedSink", "listedSink", "namedSink", "gotSink")
          // beside the answer of a request, under the answer's kind
          reached(cpg, "service-ingress") shouldBe Set("joinedSink")
      }

      "reach the callbacks of a kept or combined observable" in {
          val cpg = component(
            """
            |  changes$ = this.a.valueChanges;
            |  one() { this.changes$.subscribe((v) => this.s.bypassSecurityTrustHtml(v)); }
            |  two() {
            |    merge(this.a.valueChanges, this.b.valueChanges)
            |      .subscribe((v) => this.s.bypassSecurityTrustHtml(v));
            |  }
            |""".stripMargin
          )
          tagged(cpg, "framework-input").map(_.code) should contain("v")
          cpg.method.where(_.parameter.nameExact("v").tag.nameExact("framework-input"))
              .size shouldBe 2
      }

      "not carry a status, a fixed value or a combination of other observables" in {
          val cpg = component(
            Seq(
              "  status = toSignal(this.a.statusChanges);",
              "  fixed = toSignal(this.a.valueChanges.pipe(map(() => 'fixed')));",
              "  other$ = of('x');",
              "  others = toSignal(merge(this.other$, of('y')));",
              sink("statusSink", "this.status()"),
              sink("fixedSink", "this.fixed()"),
              sink("othersSink", "this.others()")
            ).mkString("\n")
          )
          reached(cpg) shouldBe empty
      }

      "be followed through a conversion imported under another name" in {
          val cpg = component(
            Seq(
              "  typed = sig(this.a.valueChanges);",
              sink("typedSink", "this.typed()")
            ).mkString("\n"),
            "import { toSignal as sig } from '@angular/core/rxjs-interop';\n"
          )
          reached(cpg) shouldBe Set("typedSink")
      }

      "keep the flow into the options of toSignal" in {
          val cpg = component(
            """
            |  init(q: string) {
            |    const typed = toSignal(this.a.valueChanges, { initialValue: location.hash });
            |    this.s.bypassSecurityTrustHtml(typed());
            |  }
            |""".stripMargin
          )
          val hash = cpg.call.codeExact("location.hash").l
          hash should not be empty
          cpg.call.nameExact("bypassSecurityTrustHtml")
              .reachableByFlows(hash.iterator).size should be > 0
          reached(cpg) shouldBe Set("init")
      }

      "keep a query parameter in the initialValue of a component that reads a form" in {
          val cpg = component(
            """
            |  route = inject(ActivatedRoute);
            |  init() {
            |    const q = this.route.snapshot.queryParamMap.get('q') ?? '';
            |    const typed = toSignal(this.a.valueChanges, { initialValue: q });
            |    this.s.bypassSecurityTrustHtml(typed()!);
            |  }
            |""".stripMargin,
            "import { ActivatedRoute } from '@angular/router';\n"
          )
          val query = tagged(cpg, "framework-input").filter(_.code.contains("queryParamMap"))
          query should not be empty
          cpg.call.nameExact("bypassSecurityTrustHtml")
              .reachableByFlows(query.iterator).size should be > 0
          // and the call itself, which the query parameter goes into, is no source
          cpg.call.nameExact("toSignal").tag.name("framework-input").l shouldBe empty
      }

      "be an answer, not typed text, where switchMap sends it in a request" in {
          val cpg = component(
            Seq(
              "  asked = toSignal(this.a.valueChanges.pipe(switchMap((t) => this.http.get('/x?q=' + t))));",
              "  maybe = toSignal(this.a.valueChanges.pipe(switchMap((t) => t ? this.http.get('/x?q=' + t) : of(''))));",
              "  echoed = toSignal(this.a.valueChanges.pipe(switchMap((t) => of(t))));",
              "  either = toSignal(this.a.valueChanges.pipe(switchMap((t) => t ? this.http.get('/x?q=' + t) : of(t))));",
              sink("askedSink", "this.asked()"),
              sink("maybeSink", "this.maybe()"),
              sink("echoedSink", "this.echoed()"),
              sink("eitherSink", "this.either()")
            ).mkString("\n")
          )
          reached(cpg) shouldBe Set("echoedSink", "eitherSink")
          (reached(cpg, "service-ingress") should contain).allOf("askedSink", "maybeSink")
      }

      "be an answer where it is read from an Apollo query" in {
          val cpg = component(
            """
            |  apollo = inject(Apollo);
            |  query = this.apollo.watchQuery({ query: 'q' });
            |  direct = toSignal(this.apollo.watchQuery({ query: 'q' }).valueChanges);
            |  kept = toSignal(this.query.valueChanges);
            |  directSink() { this.s.bypassSecurityTrustHtml(this.direct()); }
            |  keptSink() { this.s.bypassSecurityTrustHtml(this.kept()); }
            |  subscribed() {
            |    this.query.valueChanges.subscribe((r) => this.s.bypassSecurityTrustHtml(r));
            |  }
            |""".stripMargin,
            "import { Apollo } from 'apollo-angular';\n"
          )
          reached(cpg) shouldBe empty
          reached(cpg, "service-ingress") shouldBe Set("directSink", "keptSink", "anonymous")
      }
  }

  "the value of a form control" should {
      "be what a user typed" in {
          val cpg = component(
            Seq(
              "  h = new FormGroup({ y: new FormControl('') });",
              "  n = inject(NonNullableFormBuilder).control('');",
              "  typedGroup!: UntypedFormGroup;",
              "  get controls() { return this.h.controls; }",
              "  get one() { return this.h.get('y') as FormControl; }",
              sink("valueSink", "this.a.value"),
              sink("rawSink", "this.g.getRawValue().x"),
              sink("groupSink", "this.g.value.x"),
              sink("builtSink", "this.n.value"),
              sink("typedSink", "this.typedGroup.value"),
              sink("controlsSink", "this.h.controls.y.value"),
              sink("indexSink", "this.h.controls['y'].value"),
              sink("getSink", "this.h.get('y')!.value"),
              sink("getterSink", "this.controls.y.value"),
              sink("castSink", "this.one.value"),
              "  param(c: FormControl) { this.s.bypassSecurityTrustHtml(c.value); }",
              "  local() { const c = new FormControl(''); this.s.bypassSecurityTrustHtml(c.value); }"
            ).mkString("\n")
          )
          reached(cpg) shouldBe Set(
            "valueSink",
            "rawSink",
            "groupSink",
            "builtSink",
            "typedSink",
            "controlsSink",
            "indexSink",
            "getSink",
            "getterSink",
            "castSink",
            "param",
            "local"
          )
      }

      "not be assumed of an unknown receiver" in {
          val cpg = component(
            Seq(
              "  item = { value: 'x', controls: { y: { value: 'x' } } };",
              "  cache = new Map();",
              sink("valueSink", "this.item.value"),
              sink("controlsSink", "this.item.controls.y.value"),
              sink("getSink", "this.cache.get('y').value"),
              sink("rawSink", "this.item.getRawValue()"),
              "  param(c: Option) { this.s.bypassSecurityTrustHtml(c.value); }",
              "  local(o: any) { const c = o.make(); this.s.bypassSecurityTrustHtml(c.value); }"
            ).mkString("\n")
          )
          tagged(cpg, "framework-input") shouldBe empty
      }

      "be what a ValueChangeEvent holds, not what a status event holds" in {
          val cpg = component(
            """
            |  typed = toSignal(this.a.events.pipe(map((e) => e.value)));
            |  state = toSignal(this.a.events.pipe(map((e) => e.status)));
            |  typedSink() { this.s.bypassSecurityTrustHtml(this.typed()); }
            |  stateSink() { this.s.bypassSecurityTrustHtml(this.state()); }
            |  direct() {
            |    this.a.events.subscribe((e) => this.s.bypassSecurityTrustHtml(e.value));
            |  }
            |""".stripMargin
          )
          reached(cpg) shouldBe Set("typedSink", "anonymous")
      }
  }

  "[(ngModel)] in an inline template" should {
      "make the field it writes a source, and no other" in {
          val cpg = code(
            imports + """
            |@Component({ selector: 'i', template: '<input [(ngModel)]="term"><p>{{ fixed }}</p>' })
            |export class I {
            |  s = inject(DomSanitizer);
            |  term = '';
            |  fixed = 'x';
            |  typed() { this.s.bypassSecurityTrustHtml(this.term); }
            |  other() { this.s.bypassSecurityTrustHtml(this.fixed); }
            |}
            |""".stripMargin,
            "i.component.ts"
          )
          new ChennaiTagsPass(cpg).createAndApply()
          reached(cpg) shouldBe Set("typed")
      }
  }

  "a computed signal" should {
      // atom reports no flow into a call tagged as user input, so none is tagged where an answer,
      // or something else, may flow into the derivation
      "stay a place the answer flows into, and hand the typed text to its readers" in {
          val cpg = component(
            """
            |  typed = toSignal(this.a.valueChanges);
            |  items = toSignal(this.http.get('/items'));
            |  answerFirst = computed(() => [this.items(), this.typed()]);
            |  typedFirst = computed(() => [this.typed(), this.items()]);
            |  onlyTyped = computed(() => this.typed());
            |  one() { this.s.bypassSecurityTrustHtml(this.typedFirst()); }
            |  two() { this.s.bypassSecurityTrustHtml(this.answerFirst()); }
            |  three() { this.s.bypassSecurityTrustHtml(this.onlyTyped()); }
            |  four() {
            |    const local = computed(() => this.typed());
            |    this.s.bypassSecurityTrustHtml(local());
            |  }
            |""".stripMargin
          )
          (reached(cpg) ++ reached(cpg, "service-ingress")) shouldBe
              Set("one", "two", "three", "four")
          val derivations = cpg.call.nameExact("computed").l.map(c => c.code -> c.tag.name.l)
          derivations.filter(_._2.contains("framework-input")) shouldBe empty
          derivations.filter(_._2.contains("service-ingress")).map(_._1).size shouldBe 2
      }

      "carry both kinds where the sources are not from a form reading" in {
          val cpg = component(
            """
            |  route = inject(ActivatedRoute);
            |  items = toSignal(this.http.get('/items'));
            |  both = computed(() => [this.route.snapshot.queryParams['q'], this.items()]);
            |""".stripMargin,
            "import { ActivatedRoute } from '@angular/router';\n"
          )
          (cpg.call.nameExact("computed").tag.name.l should contain).allOf(
            "framework-input",
            "service-ingress"
          )
      }
  }
end AngularFormsTest
