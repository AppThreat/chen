package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.Config
import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language.*

/** Angular boundary semantics: decorator-declared inputs/outputs, signal inputs, the `Routes`
  * config array, and `ActivatedRoute` parameter reads.
  */
class AngularTagsTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  "Angular decorators" should {

      "tag @Input members and their this-reads as framework-input" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'app-hero' })
          |export class HeroComponent {
          |  @Input() hero: string;
          |  title = 'x';
          |  greet() { return this.hero; }
          |}
          |""".stripMargin,
            "hero.component.ts"
          ))

          cpg.tag.name("framework-input").member.name.l shouldBe List("hero")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.hero")
          // a plain member is not an input
          cpg.tag.name("framework-input").member.name.l should not contain "title"
      }

      "not bleed an @Input member onto similarly-named members" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'app-card' })
          |export class Card {
          |  @Input() id: string;
          |  idx: string;
          |  render() { return this.idx + this.id; }
          |}
          |""".stripMargin,
            "card.component.ts"
          ))

          // this.idx is NOT an @Input read, and the enclosing + call is not a field access
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.id")
      }

      "not tag @Output members as sinks" in {
          // An emitted value goes to the parent component, not out of the application. Tagged as
          // framework-output, every @Input read that reached an emit became a "flow".
          val cpg = tagged(code(
            """
          |import { Component, Input, Output, EventEmitter } from '@angular/core';
          |@Component({ selector: 'app-save' })
          |export class SaveComponent {
          |  @Input() draft = '';
          |  @Output() saved = new EventEmitter<string>();
          |  save() { this.saved.emit(this.draft); }
          |}
          |""".stripMargin,
            "save.component.ts"
          ))

          cpg.tag.name("framework-output").member.name.l shouldBe empty
          cpg.tag.name("framework-output").call.code.l shouldBe empty
      }

      "tag DomSanitizer bypass calls as framework-output" in {
          val cpg = tagged(code(
            """
          |import { DomSanitizer } from '@angular/platform-browser';
          |export class SafeComponent {
          |  constructor(private sanitizer: DomSanitizer) {}
          |  trust(html: string) { return this.sanitizer.bypassSecurityTrustHtml(html); }
          |}
          |""".stripMargin,
            "safe.component.ts"
          ))

          cpg.tag.name("framework-output").call
              .name(".*bypassSecurityTrust.*").l should not be empty
      }
  }

  "Angular signal inputs" should {

      "tag input() and input.required() members and their reads as framework-input" in {
          val cpg = tagged(code(
            """
          |import { Component, input, signal } from '@angular/core';
          |@Component({ selector: 'app-bio' })
          |export class BioComponent {
          |  bio = input<string>('');
          |  name = input.required<string>();
          |  count = signal(0);
          |  greet() { return this.bio() + this.name() + this.count(); }
          |}
          |""".stripMargin,
            "bio.component.ts"
          ))

          // count is component state, not an input, although it is read the same way
          cpg.tag.name("framework-input").member.name.l.sorted shouldBe List("bio", "name")
          cpg.tag.name("framework-input").call.code.l.sorted shouldBe List("this.bio", "this.name")
      }

      "close a flow from a signal input read to a sanitizer bypass" in {
          val cpg = tagged(code(
            """
          |import { Component, input } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |@Component({ selector: 'app-bio' })
          |export class BioComponent {
          |  bio = input<string>('');
          |  constructor(private sanitizer: DomSanitizer) {}
          |  html() {
          |    const raw = this.bio();
          |    return this.sanitizer.bypassSecurityTrustHtml(raw);
          |  }
          |}
          |""".stripMargin,
            "bio.component.ts"
          ))

          val sources = cpg.tag.name("framework-input").call.codeExact("this.bio").l
          val sinks   = cpg.tag.name("framework-output").call.l
          sources should not be empty
          sinks should not be empty
          sinks.iterator.reachableByFlows(sources.iterator).size should be > 0
      }

      "not tag a member initialised by an input function that is not Angular's" in {
          val cpg = tagged(code(
            """
          |import { Component } from '@angular/core';
          |import { input } from './prompt';
          |@Component({ selector: 'app-local' })
          |export class LocalComponent {
          |  bio = input('');
          |  read() { return this.bio(); }
          |}
          |""".stripMargin,
            "local.component.ts"
          ).moreCode(
            """
          |export function input(initial: string): () => string {
          |  return () => initial;
          |}
          |""".stripMargin,
            "prompt.ts"
          ).moreCode(
            """
          |import { Component, input } from '@angular/core';
          |import { forms } from './forms';
          |@Component({ selector: 'app-name' })
          |export class NameComponent {
          |  name = input('');
          |  box = forms.input('');
          |  rule = forms.required();
          |}
          |""".stripMargin,
            "name.component.ts"
          ))

          cpg.call.codeExact("this.bio()").size shouldBe 1
          cpg.tag.name("framework-input").member.name.l shouldBe List("name")
          cpg.tag.name("framework-input").call.code.l shouldBe empty
      }

      "tag an input.required() member when the types of @angular/core resolve" in {
          val cpg = tagged(code(
            """
          |import { Component, input } from '@angular/core';
          |@Component({ selector: 'app-name' })
          |export class NameComponent {
          |  name = input.required<string>();
          |  greet() { return this.name(); }
          |}
          |""".stripMargin,
            "name.component.ts"
          ).moreCode(
            """
          |export interface InputSignal<T> {
          |  (): T;
          |}
          |export declare const input: {
          |  <T>(initialValue?: T): InputSignal<T>;
          |  required<T>(): InputSignal<T>;
          |};
          |export declare function Component(metadata: unknown): ClassDecorator;
          |""".stripMargin,
            "node_modules/@angular/core/index.d.ts"
          ).withConfig(Config(tsTypes = true)))

          // the member has the class of the type the checker named, `import("@angular/core").InputSignal<string>`
          cpg.member.typeFullName.l should contain("@angular/core:InputSignal")
          cpg.tag.name("framework-input").member.name.l shouldBe List("name")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.name")
      }

      "tag an input() member in a class that has a method called input" in {
          val cpg = tagged(code(
            """
          |import { Component, input } from '@angular/core';
          |@Component({ selector: 'app-field' })
          |export class FieldComponent {
          |  label = input('');
          |  input(value: string) { return this.label() + value; }
          |}
          |""".stripMargin,
            "field.component.ts"
          ))

          cpg.tag.name("framework-input").member.name.l shouldBe List("label")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.label")
      }

      "tag signal inputs declared through a renamed import" in {
          val cpg = tagged(code(
            """
          |import { Component, input as field } from '@angular/core';
          |@Component({ selector: 'app-bio' })
          |export class BioComponent {
          |  bio = field<string>('');
          |  name = field.required<string>();
          |  greet() { return this.bio() + this.name(); }
          |}
          |""".stripMargin,
            "bio.component.ts"
          ))

          cpg.tag.name("framework-input").member.name.l.sorted shouldBe List("bio", "name")
          cpg.tag.name("framework-input").call.code.l.sorted shouldBe List("this.bio", "this.name")
      }

      "not tag a member that shares its name with a local variable initialised by input()" in {
          val cpg = tagged(code(
            """
          |import { Component, input } from '@angular/core';
          |@Component({ selector: 'app-local' })
          |export class LocalComponent {
          |  bio = input('');
          |  label = 'x';
          |  other = 'y';
          |  run(input: (value: string) => string) {
          |    const label = input('z');
          |    return label + this.label + this.bio();
          |  }
          |  build() {
          |    const other = input('');
          |    return other() + this.other;
          |  }
          |}
          |""".stripMargin,
            "local.component.ts"
          ))

          // the read, and the write of the field initialiser
          cpg.call.codeExact("this.label").size shouldBe 2
          cpg.call.codeExact("this.other").size shouldBe 2
          cpg.tag.name("framework-input").member.name.l shouldBe List("bio")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.bio")
      }

      "not tag a member assigned from input() in the constructor body" in {
          val cpg = tagged(code(
            """
          |import { Component, input } from '@angular/core';
          |import type { InputSignal } from '@angular/core';
          |@Component({ selector: 'app-late' })
          |export class LateComponent {
          |  bio = input('');
          |  late: InputSignal<string>;
          |  later: InputSignal<string>;
          |  constructor() {
          |    this.late = input('')
          |    this.later = input('');
          |  }
          |  read() { return this.late() + this.later() + this.bio(); }
          |}
          |""".stripMargin,
            "late.component.ts"
          ))

          cpg.call.codeExact("this.late()").size shouldBe 1
          cpg.call.codeExact("this.later()").size shouldBe 1
          cpg.tag.name("framework-input").member.name.l shouldBe List("bio")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.bio")
      }

      "not tag a member that shares its name with the condition of a conditional initialiser" in {
          val cpg = tagged(code(
            """
          |import { Component, input, signal } from '@angular/core';
          |declare const wide: boolean;
          |@Component({ selector: 'app-size' })
          |export class SizeComponent {
          |  wide = signal(false);
          |  size = wide ? input(1) : input(2);
          |  isWide() { return this.wide(); }
          |}
          |""".stripMargin,
            "size.component.ts"
          ))

          cpg.call.codeExact("this.wide()").size shouldBe 1
          cpg.tag.name("framework-input").member.name.l shouldBe empty
          cpg.tag.name("framework-input").call.code.l shouldBe empty
      }
  }

  "Angular route tables" should {

      "tag the Routes array of a routing module" in {
          val cpg = tagged(code(
            """
          |import { NgModule } from '@angular/core';
          |import { RouterModule, Routes } from '@angular/router';
          |import { HeroComponent } from './hero.component';
          |
          |const routes: Routes = [
          |  { path: 'hero/:id', component: HeroComponent },
          |  { path: '', redirectTo: 'home', pathMatch: 'full' }
          |];
          |
          |@NgModule({ imports: [RouterModule.forRoot(routes)] })
          |export class AppModule {}
          |""".stripMargin,
            "app-routing.module.ts"
          ))

          cpg.literal.where(_.tag.name("framework-route")).code.sorted.l shouldBe List(
            "\"\"",
            "\"hero/:id\""
          )
      }

      "tag provideRouter route records" in {
          val cpg = tagged(code(
            """
          |import { provideRouter } from '@angular/router';
          |export const routes = [
          |  { path: 'detail/:id', component: DetailComponent }
          |];
          |export const appConfig = { providers: [provideRouter(routes)] };
          |""".stripMargin,
            "app.config.ts"
          ))

          cpg.literal.where(_.tag.name("framework-route")).code.l shouldBe List("\"detail/:id\"")
      }
  }

  "ActivatedRoute" should {

      "tag activatedRoute reads, not only a field literally named route" in {
          val cpg = tagged(code(
            """
          |import { Component } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-detail' })
          |export class DetailComponent {
          |  constructor(private activatedRoute: ActivatedRoute) {}
          |  load() {
          |    return this.activatedRoute.snapshot.queryParams;
          |  }
          |}
          |""".stripMargin,
            "detail2.component.ts"
          ))

          val taggedCalls = cpg.tag.name("framework-input").call.code.l
          taggedCalls should contain("this.activatedRoute.snapshot.queryParams")
      }

      "tag route parameter reads as framework-input" in {
          val cpg = tagged(code(
            """
          |import { Component } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-detail' })
          |export class DetailComponent {
          |  constructor(private route: ActivatedRoute) {}
          |  load() {
          |    const id = this.route.snapshot.params['id'];
          |    const q = this.route.queryParams;
          |    return id + q;
          |  }
          |}
          |""".stripMargin,
            "detail.component.ts"
          ))

          val taggedCalls = cpg.tag.name("framework-input").call.code.l
          (taggedCalls should contain).allOf("this.route.snapshot.params", "this.route.queryParams")
      }
  }

  // Which template belongs to a component, and whether a template renders it (AppThreat/chen#368).
  "Angular template pairing" should {

      "pair a templateUrl without ./ with its template" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject, Pipe, PipeTransform } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Pipe({ name: 'trustHtml' })
          |export class TrustHtmlPipe implements PipeTransform {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  transform(value: string | undefined) { return this.sanitizer.bypassSecurityTrustHtml(value ?? ''); }
          |}
          |@Component({ selector: 'app-bare', imports: [TrustHtmlPipe], templateUrl: 'bare.component.html' })
          |export class BareComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          |""".stripMargin,
            "src/app/bare.component.ts"
          ).moreCode(
            """<div [innerHTML]="note | trustHtml"></div>""",
            "src/app/bare.component.html"
          ))
          cpg.call.nameExact("trustHtml").callee(using NoResolve).name.l should contain("transform")
      }

      "not mark app-card rendered by an app-card-list element" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'app-card', template: '' })
          |export class CardComponent { @Input() html = ''; }
          |@Component({ selector: 'app-badge', template: '' })
          |export class BadgeComponent { @Input() html = ''; }
          |@Component({ selector: 'app-card-list', template: '' })
          |export class CardListComponent { @Input() titles: string[] = []; }
          |@Component({ selector: 'app-dashboard', imports: [CardListComponent], templateUrl: './dashboard.component.html' })
          |export class DashboardComponent { protected readonly titles = ['Orders']; }
          |""".stripMargin,
            "src/app/cards.ts"
          ).moreCode(
            """<app-card-list [titles]="titles"></app-card-list>""",
            "src/app/dashboard.component.html"
          ))
          cpg.tag.name("framework-input").member.name.l.sorted shouldBe List("html", "html")
      }

      "not mark a component whose element sits in an inline template comment" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'app-note', template: '' })
          |export class NoteComponent { @Input() html = ''; }
          |@Component({ selector: 'app-board', imports: [NoteComponent], template: '<p>notes</p> <!-- <app-note html="fixed"></app-note> -->' })
          |export class BoardComponent {}
          |""".stripMargin,
            "src/app/notes.ts"
          ))
          cpg.tag.name("framework-input").member.name.l shouldBe List("html")
      }

      "pair an external template with no binding through the file's content" in {
          // no binding and no custom element: astgen 4.8.0 writes no AST for this template, so
          // only the file's stored content shows that it renders the directive with a constant.
          // Other astgen versions and platforms may emit the element; the pairing must hold
          // either way.
          val cpg = tagged(code(
            """
          |import { Component, Directive, Input } from '@angular/core';
          |@Directive({ selector: '[appStatic]' })
          |export class StaticDirective { @Input() html = ''; }
          |@Component({ selector: 'app-parent', imports: [StaticDirective], templateUrl: './parent.component.html' })
          |export class ParentComponent {}
          |""".stripMargin,
            "src/app/parent.component.ts"
          ).moreCode(
            """<div appStatic html="fixed text"></div>""",
            "src/app/parent.component.html"
          ))
          cpg.tag.name("framework-input").member.name.l shouldBe empty
      }

      "match compound, element-plus-attribute and class selectors" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'tr[app-row]', template: '' })
          |export class RowComponent { @Input() html = ''; }
          |@Component({ selector: 'app-cell[appRow]', template: '' })
          |export class CellAttrComponent { @Input() html = ''; }
          |@Component({ selector: '.app-marked', template: '' })
          |export class MarkedComponent { @Input() html = ''; }
          |@Component({ selector: 'app-page', imports: [RowComponent, CellAttrComponent, MarkedComponent], template: '<table><tr app-row html="fixed"></tr></table><app-cell appRow html="fixed"></app-cell><span class="app-marked" html="fixed"></span>' })
          |export class PageComponent {}
          |""".stripMargin,
            "src/app/selectors.ts"
          ))
          cpg.tag.name("framework-input").member.name.l shouldBe empty
      }

      "count a directive applied by its bare attribute as rendered" in {
          val cpg = tagged(code(
            """
          |import { Component, Directive, Input } from '@angular/core';
          |@Directive({ selector: '[appTip]' })
          |export class TipDirective { @Input() appTip = ''; }
          |@Directive({ selector: '[appBoundTip]' })
          |export class BoundTipDirective { @Input() appBoundTip = ''; }
          |@Component({ selector: 'app-tips', imports: [TipDirective, BoundTipDirective], template: `<span appTip="fixed"></span><span [appBoundTip]="'fixed'"></span>` })
          |export class TipsComponent {}
          |""".stripMargin,
            "src/app/tips.ts"
          ))
          cpg.tag.name("framework-input").member.name.l shouldBe empty
      }
  }

  // A child's input bound to a method, getter or the parent's own input (AppThreat/chen#367).
  "Angular input bridging" should {

      "bridge inputs bound to a field, a method, a getter and the parent's own inputs" in {
          val child = (sel: String, cls: String) =>
              s"""
          |@Component({ selector: '$sel', template: '' })
          |export class $cls {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  trusted = '';
          |  render(): void { const raw = this.html; this.trusted = this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          """.stripMargin
          val cpg = tagged(code(
            """
          |import { Component, Input, OnInit, inject, input } from '@angular/core';
          |import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          """.stripMargin + child("app-field-child", "FieldChildComponent") +
                child("app-method-child", "MethodChildComponent") +
                child("app-getter-child", "GetterChildComponent") +
                child("app-relay-child", "RelayChildComponent") +
                child("app-signal-relay-child", "SignalRelayChildComponent") +
                """
          |@Component({ selector: 'app-parent', imports: [FieldChildComponent, MethodChildComponent, GetterChildComponent, RelayChildComponent, SignalRelayChildComponent], templateUrl: './parent.component.html' })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  @Input() html = '';
          |  readonly title = input('');
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |  currentNote(): string { return this.note; }
          |  get noteText(): string { return this.note; }
          |}
          """.stripMargin,
            "src/app/children.ts"
          ).moreCode(
            """
          |<app-field-child [html]="note"></app-field-child>
          |<app-method-child [html]="currentNote()"></app-method-child>
          |<app-getter-child [html]="noteText"></app-getter-child>
          |<app-relay-child [html]="html"></app-relay-child>
          |<app-signal-relay-child [html]="title()"></app-signal-relay-child>
          """.stripMargin,
            "src/app/parent.component.html"
          ))
          // one tagged `this.html` read per child: field, method, getter, relay, signal relay
          cpg.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 5
      }

      "leave a child bound to a parent method returning a constant unbridged and untagged" in {
          val cpg = tagged(code(
            """
          |import { Component, Input, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="fixedNote()"></app-kid>' })
          |export class ParentComponent {
          |  fixedNote(): string { return 'fixed text'; }
          |}
          """.stripMargin,
            "src/app/const-method.ts"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.html").l shouldBe empty
          cpg.tag.name("framework-input").member.name.l shouldBe empty
      }

      "bridge an input bound to an arrow-function field and to a route read spelled out" in {
          val fixture = (binding: String, parentBody: String) =>
              s"""
          |import { Component, Input, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="$binding"></app-kid>' })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  $parentBody
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin
          val arrow = tagged(code(
            fixture("currentNote()", "readonly currentNote = (): string => this.note;"),
            "src/app/arrow.ts"
          ))
          arrow.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 1
          val direct = tagged(code(
            """
          |import { Component, Input, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], templateUrl: './parent.component.html' })
          |export class ParentComponent {
          |  readonly route = inject(ActivatedRoute);
          |}
          """.stripMargin,
            "src/app/direct.ts"
          ).moreCode(
            """<app-kid [html]="route.snapshot.queryParamMap.get('note')"></app-kid>""",
            "src/app/parent.component.html"
          ))
          direct.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 1
      }

      "bridge a relayed input through a grandparent binding" in {
          val cpg = tagged(code(
            """
          |import { Component, Input, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="html"></app-kid>' })
          |export class ParentComponent { @Input() html = ''; }
          |@Component({ selector: 'app-grand', imports: [ParentComponent], template: '<app-parent [html]="note"></app-parent>' })
          |export class GrandComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin,
            "src/app/relay.ts"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 1
      }

      "bridge an input bound with single quotes" in {
          val cpg = tagged(code(
            """
          |import { Component, Input, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  private readonly sanitizer = inject(DomSanitizer);
          |  @Input() html = '';
          |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: "<app-kid [html]='note'></app-kid>" })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin,
            "src/app/singlequote.ts"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 1
      }

      // An attribute name inside a quoted value, or as the tail of a longer attribute name,
      // does not render the component; a `>` inside a quoted binding expression does not end
      // the tag.
      "not count attribute names inside quoted values or longer names as rendered" in {
          val cpg = tagged(code(
            """
          |import { Component, Input } from '@angular/core';
          |@Component({ selector: 'tr[app-row]', template: '' })
          |export class RowComponent { @Input() html = ''; }
          |@Component({ selector: '.app-marked', template: '' })
          |export class MarkedComponent { @Input() html = ''; }
          |@Component({ selector: 'app-page', imports: [RowComponent, MarkedComponent], template: '<table><tr title="app-row" html="fixed"></tr></table><span subclass="app-marked" html="fixed"></span>' })
          |export class PageComponent {}
          """.stripMargin,
            "src/app/quoted.ts"
          ))
          cpg.tag.name("framework-input").member.name.l.sorted shouldBe List("html", "html")
      }

      "bridge a binding whose expression contains a quoted comparison" in {
          val cpg = tagged(code(
            """
          |import { Component, Input, OnInit, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-kid', template: '' })
          |export class KidComponent {
          |  @Input() html = '';
          |  render(): string { return this.html; }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="note.length > 0 ? note : note"></app-kid>' })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin,
            "src/app/quotedgt.ts"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.html").l.size shouldBe 1
      }
  }

  private val ngImports =
      """
      |import { Component, Directive, Input, OnInit, inject } from '@angular/core';
      |import { DomSanitizer } from '@angular/platform-browser';
      |import { ActivatedRoute } from '@angular/router';
      |""".stripMargin

  /** A child component whose `html` input reaches a sanitiser bypass. */
  private def htmlChild(selector: String, cls: String): String =
      s"""
      |@Component({ selector: '$selector', template: '' })
      |export class $cls {
      |  private readonly sanitizer = inject(DomSanitizer);
      |  @Input() html = '';
      |  render(): void { const raw = this.html; this.sanitizer.bypassSecurityTrustHtml(raw); }
      |}
      |""".stripMargin

  private def unfedInputs(cpg: Cpg): List[String] =
      cpg.tag.name("framework-input").member.name.l.sorted

  private def bridgedHtml(cpg: Cpg): Int =
      cpg.tag.name("framework-input").call.codeExact("this.html").l.size

  "Angular selector matching" should {

      "honour :not() in a selector" in {
          def fixture(attrs: String) = tagged(code(
            ngImports +
                s"""
          |@Component({ selector: 'app-x:not([disabled])', template: '' })
          |export class XComponent { @Input() html = ''; }
          |@Component({ selector: 'app-host', imports: [XComponent], template: '<app-x $attrs html="fixed"></app-x>' })
          |export class HostComponent {}
          """.stripMargin,
            "src/app/not.ts"
          ))
          unfedInputs(fixture("")) shouldBe empty
          // the excluded form does not render the component, so its input stays a source
          unfedInputs(fixture("disabled")) shouldBe List("html")
      }

      "not take an unquoted attribute value for an attribute" in {
          def fixture(row: String) = tagged(code(
            ngImports +
                s"""
          |@Component({ selector: 'tr[app-row]', template: '' })
          |export class RowComponent { @Input() html = ''; }
          |@Component({ selector: 'app-page', imports: [RowComponent], template: '<table><tr $row html="fixed"></tr></table>' })
          |export class PageComponent {}
          """.stripMargin,
            "src/app/rows.ts"
          ))
          unfedInputs(fixture("title=app-row")) shouldBe List("html")
          unfedInputs(fixture("app-row")) shouldBe empty
      }

      "not apply a directive through an attr., class. or style. binding" in {
          def fixture(span: String) = tagged(code(
            ngImports +
                s"""
          |@Directive({ selector: '[appTip]' })
          |export class TipDirective { @Input() appTip = ''; }
          |@Component({ selector: 'app-tips', imports: [TipDirective], template: '$span' })
          |export class TipsComponent {}
          """.stripMargin,
            "src/app/tips.ts"
          ))
          unfedInputs(fixture("""<span [attr.appTip]="1"></span>""")) shouldBe List("appTip")
          unfedInputs(fixture("""<span [class.appTip]="1"></span>""")) shouldBe List("appTip")
          unfedInputs(fixture("""<span [appTip]="1"></span>""")) shouldBe empty
          unfedInputs(fixture("""<span appTip="x"></span>""")) shouldBe empty
      }

      "match an attribute selector with a value only on that value" in {
          def fixture(input: String) = tagged(code(
            ngImports +
                s"""
          |@Directive({ selector: 'input[type=search]' })
          |export class SearchDirective { @Input() html = ''; }
          |@Component({ selector: 'app-form', imports: [SearchDirective], template: '$input' })
          |export class FormComponent {}
          """.stripMargin,
            "src/app/form.ts"
          ))
          unfedInputs(fixture("""<input type="text" html="fixed">""")) shouldBe List("html")
          unfedInputs(fixture("""<input type="search" html="fixed">""")) shouldBe empty
      }
  }

  "Angular input bridging from template expressions" should {

      "follow only the URL data of a route member" in {
          def fixture(expr: String) = tagged(code(
            ngImports + htmlChild("app-kid", "KidComponent") +
                s"""
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="$expr"></app-kid>' })
          |export class ParentComponent {
          |  readonly route = inject(ActivatedRoute);
          |}
          """.stripMargin,
            "src/app/route.ts"
          ))
          bridgedHtml(fixture("route.outlet")) shouldBe 0
          bridgedHtml(fixture("route.snapshot.queryParams.q")) shouldBe 1
      }

      "follow an inherited method the parent does not override" in {
          val cpg = tagged(code(
            ngImports + htmlChild("app-kid", "KidComponent") +
                """
          |export class BaseParent {
          |  protected readonly route = inject(ActivatedRoute);
          |  note(): string { return this.route.snapshot.queryParamMap.get('n') ?? ''; }
          |}
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="note()"></app-kid>' })
          |export class ParentComponent extends BaseParent {}
          """.stripMargin,
            "src/app/inherit.ts"
          ))
          bridgedHtml(cpg) shouldBe 1
      }

      "read an inline template with escaped quotes as the string it spells" in {
          val cpg = tagged(code(
            ngImports + htmlChild("app-kid", "KidComponent") +
                """
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]=\'note\'></app-kid>' })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin,
            "src/app/escaped.ts"
          ))
          bridgedHtml(cpg) shouldBe 1
      }

      "follow the expressions a template literal binding interpolates" in {
          def fixture(literal: String) = tagged(code(
            ngImports + htmlChild("app-kid", "KidComponent") +
                s"""
          |@Component({ selector: 'app-parent', imports: [KidComponent], template: '<app-kid [html]="$literal"></app-kid>' })
          |export class ParentComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  note = '';
          |  ngOnInit(): void { this.note = this.route.snapshot.queryParamMap.get('note') ?? ''; }
          |}
          """.stripMargin,
            "src/app/literal.ts"
          ))
          bridgedHtml(fixture("`<b>$${note}</b>`")) shouldBe 1
          // no interpolation: a constant, which neither bridges nor leaves the input a source
          val constant = fixture("`<b>fixed</b>`")
          bridgedHtml(constant) shouldBe 0
          unfedInputs(constant) shouldBe empty
      }
  }
end AngularTagsTest
