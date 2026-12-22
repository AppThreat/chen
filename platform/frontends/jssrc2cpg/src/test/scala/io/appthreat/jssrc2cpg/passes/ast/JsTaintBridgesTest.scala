package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.{Cpg, Operators}
import io.shiftleft.semanticcpg.language.*

/** What carries a JavaScript value where no call does: class fields read by another method,
  * reactive derivations, closures over a component's top-level variables, and member chains - the
  * last two in the def-use edges themselves.
  */
class JsTaintBridgesTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def show(paths: Iterator[Path]): List[String] =
      paths.map(_.elements.map(_.code).mkString(" -> ")).l

  "Def-use edges" should {
      "carry a value through a read of a read" in {
          val cpg = code(
            """
          |function a(e, route) {
          |  const el = document.getElementById('out');
          |  el.innerHTML = e.data.html;
          |  el.outerHTML = route.query.next;
          |}
          |""".stripMargin,
            "nested.js"
          )
          val sinks = cpg.call.nameExact(Operators.assignment).code("el\\.(inner|outer)HTML = .*")
          show(sinks.reachableByFlows(cpg.parameter.nameExact("e"))) should not be empty
          show(cpg.call.nameExact(Operators.assignment).code("el\\.outerHTML.*")
              .reachableByFlows(cpg.parameter.nameExact("route"))) should not be empty
      }

      "carry a value into an optional call on it" in {
          val cpg = code(
            """
          |async function post(request) {
          |  const form = await request.formData();
          |  const next = form.get('next')?.toString() ?? '/';
          |  location.assign(next);
          |}
          |""".stripMargin,
            "optional.js"
          )
          // a member call through `?.` is a call on its object, named after the member
          cpg.call.nameExact("toString").receiver.code.l shouldBe List(
            "(_tmp_0 = form.get('next')).toString"
          )
          show(
            cpg.call.nameExact("assign").reachableByFlows(cpg.parameter.nameExact("request"))
          ) should not be empty
      }

      "carry a captured variable to every read in the closure, not only the first" in {
          val cpg = code(
            """
          |export default function Go(params) {
          |  const next = params.get('next');
          |  function handle() {
          |    if (next) {
          |      window.location.href = next;
          |    }
          |  }
          |  return handle;
          |}
          |""".stripMargin,
            "go.js"
          )
          val sink =
              cpg.call.nameExact(Operators.assignment).code("window\\.location\\.href = next")
          show(sink.reachableByFlows(cpg.call.nameExact("get"))) should not be empty
      }
  }

  "The member bridge" should {
      "make a field assigned from a source a source where another method reads it" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-o', template: '' })
          |export class OComponent {
          |  private route = inject(ActivatedRoute);
          |  orderId: string;
          |  label = 'x';
          |  ngOnInit() {
          |    this.route.paramMap.subscribe(pm => { this.orderId = pm.get('id'); });
          |  }
          |  open() { window.open('/ftp/order_' + this.orderId + '.pdf'); window.open(this.label); }
          |}
          |""".stripMargin,
            "o.component.ts"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("this.orderId")
          cpg.tag.name("framework-input").call.code.l should not contain "this.label"
      }

      // The writing method holds no source itself: it forwards its parameter (AppThreat/chen#369).
      "make a field a method fills from its parameter a source, through locals and derivations" in {
          def fixture(rememberBody: String) =
              s"""
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-fs', template: '' })
          |export class FieldSetterComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  private q = '';
          |  trusted = '';
          |  ngOnInit(): void {
          |    const fromUrl = this.route.snapshot.queryParamMap.get('q') ?? '';
          |    this.remember(fromUrl);
          |  }
          |  private remember(value: string): void { $rememberBody }
          |  render(): void { const raw = this.q; this.trusted = this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          """.stripMargin
          val direct = tagged(code(fixture("this.q = value;"), "fs1.component.ts"))
          direct.tag.name("framework-input").call.code.l should contain("this.q")
          val local =
              tagged(code(fixture("const kept = value; this.q = kept;"), "fs2.component.ts"))
          local.tag.name("framework-input").call.code.l should contain("this.q")
          val trimmed = tagged(code(fixture("this.q = value.trim();"), "fs3.component.ts"))
          trimmed.tag.name("framework-input").call.code.l should contain("this.q")
      }

      "carry a service field set from a parameter to a method that reads it back" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject, Injectable } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Injectable({ providedIn: 'root' })
          |export class SearchStateService {
          |  private term = '';
          |  setTerm(value: string): void { this.term = value; }
          |  currentTerm(): string { return this.term; }
          |}
          |@Component({ selector: 'app-search-box', template: '' })
          |export class SearchBoxComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly state = inject(SearchStateService);
          |  ngOnInit(): void {
          |    const fromUrl = this.route.snapshot.queryParamMap.get('q') ?? '';
          |    this.state.setTerm(fromUrl);
          |  }
          |}
          |@Component({ selector: 'app-search-summary', template: '' })
          |export class SearchSummaryComponent {
          |  private readonly state = inject(SearchStateService);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted = '';
          |  render(): void { const term = this.state.currentTerm(); this.trusted = this.sanitizer.bypassSecurityTrustHtml(term); }
          |}
          """.stripMargin,
            "search.components.ts"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("this.term")
      }

      "make a constructor-filled field read in another method a source" in {
          val cpg = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |class Labelled {
          |  constructor(private readonly label: string) {}
          |  show() { return this.label; }
          |}
          |function handler(req, res) {
          |  new Job(req.query.cmd).run();
          |  const labelled = new Labelled(req.query.q);
          |  res.send(labelled.show());
          |}
          """.stripMargin,
            "job.js"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
          cpg.tag.name("framework-input").call.codeExact("this.label").l should not be empty
      }

      "follow a field written through a setter accessor and an arrow-function property" in {
          val setter = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-set', template: '' })
          |export class SetComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  private stored = '';
          |  trusted = '';
          |  set q(value: string) { this.stored = value; }
          |  ngOnInit(): void { this.q = this.route.snapshot.queryParamMap.get('q') ?? ''; }
          |  render(): void { const raw = this.stored; this.trusted = this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          """.stripMargin,
            "setter.component.ts"
          ))
          setter.tag.name("framework-input").call.code.l should contain("this.stored")
          val arrow = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-arrow', template: '' })
          |export class ArrowComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  private q = '';
          |  trusted = '';
          |  private readonly remember = (value: string): void => { this.q = value; };
          |  ngOnInit(): void { this.remember(this.route.snapshot.queryParamMap.get('q') ?? ''); }
          |  render(): void { const raw = this.q; this.trusted = this.sanitizer.bypassSecurityTrustHtml(raw); }
          |}
          """.stripMargin,
            "arrowprop.component.ts"
          ))
          arrow.tag.name("framework-input").call.code.l should contain("this.q")
      }

      // A local computed by a call rooted at the parameter still hands it on; decorated
      // parameter properties declare fields; setter and arrow callers in subclasses count;
      // constructor matching is scoped to the class's file, its importers and aliases.
      "follow computed-through-local fills, decorated param properties and subclass callers" in {
          val computed = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-cl', template: '' })
          |export class ComputedLocalComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private q = '';
          |  ngOnInit(): void { this.remember(this.route.snapshot.queryParamMap.get('q') ?? ''); }
          |  private remember(value: string): void { const t = value.trim(); this.q = t; }
          |  render(): string { return this.q; }
          |}
          """.stripMargin,
            "computed-local.ts"
          ))
          computed.tag.name("framework-input").call.code.l should contain("this.q")
          val decorated = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |function Inject(token: string) { return (target: any, key: string) => {}; }
          |class Job {
          |  constructor(@Inject('cmd') private readonly cmd: string) {}
          |  run() { exec(this.cmd); }
          |}
          |function handler(req, res) { new Job(req.query.cmd).run(); res.send('ok'); }
          """.stripMargin,
            "decorated.ts"
          ))
          decorated.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
          val subclassSetter = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |class Base {
          |  private stored = '';
          |  set q(v) { this.stored = v; }
          |  run() { exec(this.stored); }
          |}
          |class Sub extends Base {
          |  fill(req) { this.q = req.query.x; }
          |}
          |function handler(req, res) { const s = new Sub(); s.fill(req); s.run(); res.send('ok'); }
          """.stripMargin,
            "subsetter.js"
          ))
          subclassSetter.tag.name("framework-input").call.codeExact("this.stored").l should not be empty
          val subclassArrow = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |class Base {
          |  private cmd = '';
          |  readonly remember = (v) => { this.cmd = v; };
          |  run() { exec(this.cmd); }
          |}
          |class Sub extends Base {
          |  fill(req) { this.remember(req.query.x); }
          |}
          |function handler(req, res) { const s = new Sub(); s.fill(req); s.run(); res.send('ok'); }
          """.stripMargin,
            "subarrow.js"
          ))
          subclassArrow.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
      }

      "scope constructor matching to the class's file, importers and aliases" in {
          val alias = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |function handler(req, res) {
          |  const J = Job;
          |  new J(req.query.cmd).run();
          |  res.send('ok');
          |}
          """.stripMargin,
            "alias.js"
          ))
          alias.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
          val collision = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |export class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |export function victim() { return new Job('fixed').run(); }
          """.stripMargin,
            "victim.js"
          ).moreCode(
            """
          |import { exec } from 'node:child_process';
          |class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |export function handler(req, res) { new Job(req.query.cmd).run(); res.send('ok'); }
          """.stripMargin,
            "other.js"
          ))
          // victim.js constructs its own Job with a constant; the same-named class in other.js,
          // constructed with request data, lends it no source
          val victimReads = collision.tag.name("framework-input").call
              .codeExact("this.cmd").l.filter(_.method.filename == "victim.js")
          victimReads shouldBe empty
          val otherReads = collision.tag.name("framework-input").call
              .codeExact("this.cmd").l.filter(_.method.filename == "other.js")
          otherReads should not be empty
      }

      "follow a field filled by an inherited constructor" in {
          val cpg = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |class LoggedJob extends Job {}
          |function handler(req, res) {
          |  new LoggedJob(req.query.cmd).run();
          |  res.send('ok');
          |}
          """.stripMargin,
            "logged.js"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
      }
  }

  "The reactive bridge" should {
      "not make an instance read of a field a source because a static field of its name is one" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'app-s', template: '' })
          |export class SComponent {
          |  static orderId = inject(ActivatedRoute).snapshot.paramMap.get('id');
          |  orderId = 'x';
          |  route = inject(ActivatedRoute);
          |  id = this.route.snapshot.paramMap.get('id');
          |  open() { window.open('/ftp/' + this.orderId); window.open('/ftp/' + this.id); }
          |}
          |""".stripMargin,
            "s.component.ts"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("this.id")
          cpg.tag.name("framework-input").call.code.l should not contain "this.orderId"
      }

      "make a derived value a source, and a sanitising derivation a sanitiser" in {
          val cpg = tagged(code(
            """
          |import { computed } from 'vue';
          |import { useRoute } from 'vue-router';
          |import DOMPurify from 'dompurify';
          |const route = useRoute();
          |const id = computed(() => route.params.id);
          |const clean = computed(() => DOMPurify.sanitize(String(route.query.q)));
          |export function render(el) { el.innerHTML = id.value; el.outerHTML = clean.value; }
          |""".stripMargin,
            "view.js"
          ))
          cpg.tag.name("framework-input").identifier.name.l should contain("id")
          cpg.tag.name("sanitizer-xss").call.code.l.filter(
            _.startsWith("computed")
          ) should not be empty
      }

      "stop at a sanitiser when looking for a source" in {
          val cpg = tagged(code(
            """
          |import { useParams } from 'react-router-dom';
          |export default function Order() {
          |  const { id } = useParams();
          |  const n = Number(id);
          |  function show(el) { el.innerHTML = '<b>' + n + '</b>'; }
          |  return <div onClick={show} />;
          |}
          |""".stripMargin,
            "order.jsx"
          ))
          cpg.tag.name("framework-input").identifier.name.l should not contain "n"
      }
  }

  "A component element" should {
      "carry any of its attributes into the component's props" in {
          val cpg = code(
            """
          |import RichText from './RichText';
          |export function Page(q) {
          |  return <RichText title="About" label={'x'} html={q} />;
          |}
          |""".stripMargin,
            "page.jsx"
          ).moreCode(
            """
          |export default function RichText({ html }) {
          |  document.getElementById('out').innerHTML = html;
          |  return null;
          |}
          |""".stripMargin,
            "RichText.jsx"
          )
          tagged(cpg)
          val element = cpg.call.nameExact("RichText").l
          element.argument.code.l shouldBe List("{q}")
          element.callee(using NoResolve).fullName.l should contain(
            "RichText.jsx::program:RichText"
          )
          val sink = cpg.call.nameExact(Operators.assignment).code(".*innerHTML = html")
          show(sink.reachableByFlows(cpg.parameter.nameExact("q"))) should not be empty
      }
  }

  "A single-file component" should {
      "take a source an element passes into its props, with where it came from" in {
          val cpg = tagged(code(
            """<script setup lang="ts">
          |const route = useRoute()
          |const slug = computed(() => String(route.params.slug))
          |const { data: article } = await useFetch(() => `/api/articles/${encodeURIComponent(slug.value)}`)
          |</script>
          |
          |<template>
          |  <article v-if="article">
          |    <h1>{{ article.title }}</h1>
          |    <ArticleBody :html="article.body" />
          |  </article>
          |</template>
          |""".stripMargin,
            "app/pages/article/[slug].vue"
          ).moreCode(
            """<script setup lang="ts">
          |defineProps<{ html: string }>()
          |</script>
          |
          |<template>
          |  <div v-html="html"></div>
          |</template>
          |""".stripMargin,
            "app/components/ArticleBody.vue"
          ).moreCode("""{ "dependencies": { "nuxt": "^4.0.0" } }""", "package.json"))
          val element = cpg.call.nameExact("ArticleBody").l
          element.argument.isCall.nameExact("<operator>.jsxProps").argument.code.l shouldBe List(
            "article.body"
          )
          val read =
              cpg.identifier.nameExact("html").filter(_.method.filename.contains("ArticleBody")).l
          read.tag.name.l should contain("service-ingress")
          read.tag.name.l should contain("via:app/pages/article/[slug].vue#4")
      }
  }

  "Framework links" should {
      "carry a Svelte action's bound value into the action, only where a source reaches it" in {
          val cpg = tagged(code(
            """<script>
          |import { page } from '$app/state';
          |import { tooltip } from './tooltip';
          |</script>
          |<span use:tooltip={page.url.searchParams.get('tip')}>?</span>
          |<span use:tooltip={'Fixed help'}>?</span>
          |""".stripMargin,
            "src/routes/+page.svelte"
          ).moreCode(
            """
          |export function tooltip(node, markup) { node.innerHTML = markup; }
          |""".stripMargin,
            "src/routes/tooltip.ts"
          ).moreCode("""{ "dependencies": { "@sveltejs/kit": "^2.0.0" } }""", "package.json"))
          cpg.method.nameExact("tooltip").parameter.nameExact("markup").tag.name.l should contain(
            "via:src/routes/+page.svelte#5"
          )
      }

      "resolve calls of a SolidStart query to the wrapped function" in {
          val cpg = code(
            """
          |import { query } from '@solidjs/router';
          |export const getUser = query(async (id) => {
          |  const res = await fetch(`https://users.internal/v1/users/${id}`);
          |  return res.json();
          |}, 'user');
          |""".stripMargin,
            "src/lib/api.ts"
          ).moreCode(
            """
          |import { useParams, createAsync } from '@solidjs/router';
          |import { getUser } from '../lib/api';
          |export default function Profile() {
          |  const params = useParams();
          |  const user = createAsync(() => getUser(params.id));
          |  return <p>{user()?.name}</p>;
          |}
          |""".stripMargin,
            "src/routes/profile.tsx"
          )
          tagged(cpg)
          cpg.call.nameExact("getUser").callee(using NoResolve).isMethod.filename.l should contain(
            "src/lib/api.ts"
          )
      }

      "follow an Alpine component's properties, not a sanitising getter's siblings" in {
          val cpg = tagged(code(
            """
          |import Alpine from 'alpinejs';
          |import DOMPurify from 'dompurify';
          |Alpine.data('search', () => ({
          |  q: new URLSearchParams(window.location.search).get('q') ?? '',
          |  get highlighted() { return `<mark>${this.q}</mark>`; },
          |  get clean() { return DOMPurify.sanitize(this.q); },
          |}));
          |""".stripMargin,
            "app.js"
          ).moreCode(
            """<section x-data="search">
          |  <p x-html="highlighted"></p>
          |  <p x-html="clean"></p>
          |</section>
          |""".stripMargin,
            "index.html"
          ).moreCode("""{ "dependencies": { "alpinejs": "^3.14.0" } }""", "package.json"))
          val reads = cpg.call.code("search_data\\.(highlighted|clean)").l
          reads.filter(_.code.endsWith("highlighted")).tag.name.l should contain("framework-input")
          reads.filter(_.code.endsWith("clean")).tag.name.l should not contain "framework-input"
      }

      "take getServerSideProps' props, even through satisfies, into the page" in {
          val cpg = tagged(code(
            """
          |import type { GetServerSideProps } from 'next';
          |export const getServerSideProps = (async (context) => {
          |  const notice = String(context.query.notice ?? '');
          |  return { props: { notice } };
          |}) satisfies GetServerSideProps;
          |export default function Page({ notice }) {
          |  return <div dangerouslySetInnerHTML={{ __html: notice }} />;
          |}
          |""".stripMargin,
            "pages/legacy.tsx"
          ).moreCode("""{ "dependencies": { "next": "^15.0.0" } }""", "package.json"))
          cpg.method.nameExact("getServerSideProps").parameter.nameExact("context").tag.name.l should
              contain("framework-input")
          cpg.method.nameExact("Page").parameter.indexFrom(1).tag.name.l should contain(
            "via:pages/legacy.tsx#4"
          )
      }

      "carry an Options API computed property into the template" in {
          val cpg = tagged(code(
            """<template>
          |  <div v-html="notice"></div>
          |  <div v-html="fixed"></div>
          |</template>
          |<script lang="ts">
          |import { defineComponent } from 'vue'
          |export default defineComponent({
          |  computed: {
          |    notice(): string { return `<p>${this.$route.query.msg ?? ''}</p>` },
          |    fixed(): string { return '<p>hello</p>' },
          |  },
          |})
          |</script>
          |""".stripMargin,
            "src/views/Legacy.vue"
          ).moreCode(
            """{ "dependencies": { "vue": "^3.5.0", "vue-router": "^4.6.0" } }""",
            "package.json"
          ))
          val reads =
              cpg.identifier.nameExact("notice", "fixed").filter(_.lineNumber.exists(_ <= 3)).l
          reads.filter(_.name == "notice").tag.name.l should contain("framework-input")
          reads.filter(_.name == "fixed").tag.name.l should not contain "framework-input"
      }

      "resolve a handler looked up in a Map to the functions registered in it" in {
          val cpg = code(
            """
          |const routes = new Map();
          |export function route(name, handler) { routes.set(name, handler); }
          |export function start(outlet) {
          |  const current = { param: location.hash.slice(1) };
          |  const handler = routes.get('home');
          |  handler(outlet, current);
          |}
          |""".stripMargin,
            "router.js"
          ).moreCode(
            """
          |export function home(outlet, { param }) { outlet.innerHTML = param; }
          |""".stripMargin,
            "views.js"
          ).moreCode(
            """
          |import { route } from './router.js';
          |import * as views from './views.js';
          |route('home', views.home);
          |""".stripMargin,
            "main.js"
          )
          tagged(cpg)
          cpg.call.nameExact("handler").callee(using NoResolve).isMethod.name.l should contain(
            "home"
          )
          val sink = cpg.call.nameExact(Operators.assignment).code("outlet\\.innerHTML = param")
          show(sink.reachableByFlows(cpg.call.code("location\\.hash"))) should not be empty
      }
  }

  "Ember templates" should {
      def emberApp =
          code(
            """
          |import Route from '@ember/routing/route';
          |export default class PostRoute extends Route {
          |  async model(params) {
          |    const slug = params.post_id;
          |    return { slug, title: 'Hello' };
          |  }
          |}
          |""".stripMargin,
            "app/routes/post.js"
          ).moreCode(
            """
          |import PostHeader from 'docs-app/components/post-header';
          |<template>
          |  <PostHeader @slug={{@model.slug}} @title={{@model.title}} />
          |</template>
          |""".stripMargin,
            "app/templates/post.gjs"
          ).moreCode(
            """
          |import Component from '@glimmer/component';
          |import { htmlSafe } from '@ember/template';
          |export default class PostHeader extends Component {
          |  get crumb() { return `<b>${this.args.slug}</b>`; }
          |  get heading() { return htmlSafe(this.crumb); }
          |  get title() { return htmlSafe(this.args.title); }
          |  <template><h1>{{this.heading}}</h1></template>
          |}
          |""".stripMargin,
            "app/components/post-header.gjs"
          ).moreCode(
            """
          |import Controller from '@ember/controller';
          |export default class SearchController extends Controller {
          |  queryParams = ['q'];
          |  q = '';
          |}
          |""".stripMargin,
            "app/controllers/search.js"
          ).moreCode(
            """<p>{{this.q}}</p>
          |<p>{{{this.q}}}</p>
          |""".stripMargin,
            "app/templates/search.hbs"
          ).moreCode(
            """
          |import { modifier } from 'ember-modifier';
          |export default modifier((element, [markup]) => {
          |  element.innerHTML = markup;
          |});
          |""".stripMargin,
            "app/modifiers/inner-html.js"
          ).moreCode(
            """
          |import Component from '@glimmer/component';
          |import { service } from '@ember/service';
          |import innerHtml from 'docs-app/modifiers/inner-html';
          |export default class Snippet extends Component {
          |  @service router;
          |  get snippet() { return this.router.currentRoute.queryParams.s; }
          |  <template><div {{innerHtml this.snippet}}></div></template>
          |}
          |""".stripMargin,
            "app/components/snippet.gjs"
          ).moreCode(
            """{ "name": "docs-app", "exports": { "./*": "./app/*" }, "dependencies": { "ember-source": "~6.12.0" } }""",
            "package.json"
          )

      "carry a route's model through its template and a component's arguments to a getter" in {
          val cpg = tagged(emberApp)
          // `@model.slug` is the route's `params.post_id`; `@model.title` a constant
          val args = cpg.tag.name("framework-input").call
              .filter(_.file.name.headOption.contains("app/components/post-header.gjs")).code.l
          args should contain("this.args.slug")
          args should not contain "this.args.title"
          // a getter read is what the getter returns, and says where that came from
          val crumb = cpg.call.code("this\\.crumb").filter(_.inCall.name.contains("htmlSafe")).l
          crumb.tag.name.l should contain("framework-input")
          crumb.tag.name.filter(_.startsWith("via:app/routes/post.js")).l should not be empty
          val sink = cpg.call.nameExact("htmlSafe").code("htmlSafe\\(this\\.crumb\\)")
          show(sink.reachableByFlows(crumb.iterator)) should not be empty
      }

      "make a controller's query parameter the route template's this, and {{{x}}} the sink" in {
          val cpg = tagged(emberApp)
          val raw = cpg.tag.name("xss").call.filter(
            _.file.name.headOption.contains("app/templates/search.hbs")
          ).l
          raw.map(_.code) shouldBe List("{this.q}")
          raw.flatMap(_.lineNumber).map(_.intValue) shouldBe List(2)
          // the read says it is the controller's `queryParams` entry
          val q = cpg.call.code("this\\.q").filter(
            _.file.name.headOption.contains("app/templates/search.hbs")
          ).l
          q.tag.name.l should contain("framework-input")
          q.tag.name.filter(_.startsWith("via:app/controllers/search.js")).l should not be empty
      }

      "hand a modifier the values a template invokes it with" in {
          val cpg = tagged(emberApp)
          cpg.method.filename("app/modifiers/inner-html.js").parameter.tag.name("framework-input")
              .l should not be empty
          val sink = cpg.call.code("element\\.innerHTML = markup")
          show(sink.reachableByFlows(cpg.tag.name("framework-input").parameter)) should not be empty
      }
  }

  "Provenance" should {
      "name where a bridged source came from: Astro locals written by middleware" in {
          val cpg = tagged(code(
            """
          |import { defineMiddleware } from 'astro:middleware';
          |export const onRequest = defineMiddleware((context, next) => {
          |  context.locals.banner = context.url.searchParams.get('banner');
          |  context.locals.theme = 'dark';
          |  return next();
          |});
          |""".stripMargin,
            "src/middleware.ts"
          ).moreCode(
            """
          |const banner = Astro.locals.banner;
          |const theme = Astro.locals.theme;
          |""".stripMargin,
            "src/layouts/Base.ts"
          ).moreCode("""{ "dependencies": { "astro": "^5.0.0" } }""", "package.json"))
          val bridged = cpg.call.code("Astro\\.locals\\.banner").l
          bridged.tag.name.l should contain("framework-input")
          bridged.tag.name.l should contain("via:src/middleware.ts#4")
          // a field middleware set to a constant is no source
          cpg.call.code("Astro\\.locals\\.theme").tag.name.l should not contain "framework-input"
      }
  }

  "constructor callers of a class" should {

      "not take a same-named class imported from a package for the project's class" in {
          def fixture(importLine: String) = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |export class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          """.stripMargin,
            "job.js"
          ).moreCode(
            s"""
          |$importLine
          |export function handler(req, res) { new Job(req.query.name); res.send('ok'); }
          """.stripMargin,
            "queue.js"
          ))
          fixture("import { Job } from 'bullmq';").tag.name("framework-input").call
              .codeExact("this.cmd").l shouldBe empty
          fixture("import { Job } from './job';").tag.name("framework-input").call
              .codeExact("this.cmd").l should not be empty
      }

      "follow a subclass constructor through what it passes to super" in {
          def fixture(subclassCtor: String) = tagged(code(
            s"""
          |import { exec } from 'node:child_process';
          |class Base {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |class Sub extends Base {
          |  $subclassCtor
          |}
          |export function handler(req, res) { new Sub(req.query.label).run(); res.send('ok'); }
          """.stripMargin,
            "sub.js"
          ))
          def cmdReads(cpg: Cpg) = cpg.tag.name("framework-input").call.codeExact("this.cmd").l
          cmdReads(
            fixture("constructor(label) { super('ls'); this.label = label; }")
          ) shouldBe empty
          cmdReads(fixture("constructor(label) { super(label); }")) should not be empty
          // no constructor of its own: the base's runs with the caller's arguments
          cmdReads(fixture("")) should not be empty
      }

      "read a parameter property behind a decorator with nested parentheses" in {
          val cpg = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |function Inject(token: any) { return (target: any, key: string) => {}; }
          |function forwardRef(f: any) { return f; }
          |class Job {
          |  constructor(@Inject(forwardRef(() => 'cmd')) private readonly cmd: string) {}
          |  run() { exec(this.cmd); }
          |}
          |function handler(req, res) { new Job(req.query.cmd).run(); res.send('ok'); }
          """.stripMargin,
            "decorated.ts"
          ))
          cpg.tag.name("framework-input").call.codeExact("this.cmd").l should not be empty
      }

      /** The reads of `this.cmd` tagged as a source when `job.js` declares `Job` and `queue.js`
        * holds `queue`.
        */
      def jobReads(queue: String): List[String] =
          tagged(code(
            """
          |import { exec } from 'node:child_process';
          |export class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          """.stripMargin,
            "job.js"
          ).moreCode(queue, "queue.js")).tag.name("framework-input").call.codeExact("this.cmd").l
              .map(_.code)

      def handler(body: String): String =
          s"export function handler(req, res) { $body; res.send('ok'); }"

      "follow an alias only of the class the file sees" in {
          def aliased(from: String) = jobReads(
            s"import { Job } from '$from';\n" +
                handler("const J = Job; new J(req.query.cmd)")
          )
          aliased("some-pkg") shouldBe empty
          aliased("./job") should not be empty
      }

      "find an alias in the module or an enclosing function" in {
          val imported = "import { Job } from './job';\n"
          jobReads(imported + "const J = Job;\n" + handler("new J(req.query.cmd)")) should
              not be empty
          jobReads(
            imported + handler("const J = Job; [1].forEach(() => new J(req.query.cmd))")
          ) should not be empty
      }

      "not take an alias from another function, or one an inner name shadows" in {
          val imported = "import { Job } from './job';\n"
          jobReads(
            imported + "function other() { const J = Job; return J; }\n" +
                handler("new J(req.query.cmd)")
          ) shouldBe empty
          jobReads(
            imported + "function outer() { function other() { const J = Job; } }\n" +
                handler("new J(req.query.cmd)")
          ) shouldBe empty
          jobReads(
            imported + "const J = Job;\n" + handler("const J = Date; new J(req.query.cmd)")
          ) shouldBe empty
          jobReads(
            imported + "const J = Job;\nfunction make(J, v) { return new J(v); }\n" +
                handler("make(Date, req.query.cmd)")
          ) shouldBe empty
      }

      "follow a renamed import of the class" in {
          def renamed(from: String) = jobReads(
            s"import { Job as J } from '$from';\n" + handler("new J(req.query.cmd)")
          )
          renamed("./job") should not be empty
          renamed("some-pkg") shouldBe empty
          renamed("./other") shouldBe empty
          jobReads(
            handler("const { Job: J } = require('./job'); new J(req.query.cmd)")
          ) should not be empty
      }

      "let an imported qualifier decide which class is constructed" in {
          def qualified(importLine: String) =
              jobReads(importLine + "\n" + handler("new jobs.Job(req.query.cmd)"))
          qualified("import * as jobs from './job';") should not be empty
          qualified("const jobs = require('./job');") should not be empty
          qualified("import * as jobs from './other';") shouldBe empty
          // a package's `Job` is not the file's own
          def sameFile(importLine: String) = tagged(code(
            s"""
          |$importLine
          |import { exec } from 'node:child_process';
          |class Job {
          |  constructor(cmd) { this.cmd = cmd; }
          |  run() { exec(this.cmd); }
          |}
          |export function handler(req, res) { new lib.Job(req.query.cmd); res.send('ok'); }
          """.stripMargin,
            "same.js"
          )).tag.name("framework-input").call.codeExact("this.cmd").l
          sameFile("import * as lib from 'some-pkg';") shouldBe empty
          // a qualifier that is no import leaves the name to the file
          sameFile("const lib = registry();") should not be empty
      }

      "follow an import that carries a query" in {
          jobReads(
            "import { Job } from './job.js?v=1';\n" + handler("new Job(req.query.cmd)")
          ) should not be empty
      }

      "end when classes inherit from each other" in {
          val cpg = code(
            """
          |import { B } from './b';
          |export class A extends B { constructor(cmd) { this.cmd = cmd; } }
          """.stripMargin,
            "a.js"
          ).moreCode(
            """
          |import { A } from './a';
          |export class B extends A {}
          """.stripMargin,
            "b.js"
          )
          cpg.typeDecl.nameExact("A", "B").inheritsFromTypeFullName.toSet.size shouldBe 2
          @volatile var finished = false
          val run = new Thread(() =>
            tagged(cpg)
            finished = true
          )
          // a daemon, so that a search that never ends fails this test and no more
          run.setDaemon(true)
          run.start()
          run.join(60000)
          finished shouldBe true
      }
  }
end JsTaintBridgesTest
