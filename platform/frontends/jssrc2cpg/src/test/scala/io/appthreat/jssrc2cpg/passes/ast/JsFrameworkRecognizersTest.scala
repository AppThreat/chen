package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language.*

/** The framework recognizers of `taggers/js`: Angular, React and its kin, Vue/Nuxt and Nitro,
  * Svelte, Lit, jQuery, Ember and Node.js on the server side.
  */
class JsFrameworkRecognizersTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def flows(cpg: Cpg, sinkTag: String, sourceTag: String = "framework-input"): Int =
    val sinks = cpg.tag.name(sinkTag).call.l ++ cpg.tag.name(sinkTag).identifier.l
    val sources =
        cpg.tag.name(sourceTag).call.l ++ cpg.tag.name(sourceTag).parameter.l ++
            cpg.tag.name(sourceTag).identifier.l
    sinks.iterator.reachableByFlows(sources.iterator).size

  "Angular" should {
      "type injected route, location and HTTP members, whatever they are called" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { ActivatedRoute, Router } from '@angular/router';
          |import { Location } from '@angular/common';
          |@Component({ selector: 'app-x', template: '' })
          |export class XComponent {
          |  private readonly ar = inject(ActivatedRoute);
          |  private readonly loc = inject(Location);
          |  constructor(private nav: Router) {}
          |  ngOnInit() {
          |    const q = this.ar.snapshot.queryParams.q;
          |    this.ar.paramMap.subscribe(pm => console.log(pm.get('id')));
          |    const path = this.loc.path();
          |    const url = this.nav.url;
          |  }
          |}
          |""".stripMargin,
            "x.component.ts"
          ))
          val inputs = cpg.tag.name("framework-input").call.code.l
          (inputs should contain).allOf(
            "this.ar.snapshot.queryParams",
            "this.ar.snapshot.queryParams.q",
            "this.loc.path()",
            "this.nav.url"
          )
          cpg.tag.name("framework-input").parameter.name.l shouldBe List("pm")
      }

      "carry HttpClient responses through a service method to the subscriber, not tag the request" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { FeedService } from './feed.service';
          |@Component({ selector: 'app-feed', template: '' })
          |export class FeedComponent {
          |  private feeds = inject(FeedService);
          |  constructor(private sanitizer: DomSanitizer) {}
          |  load() {
          |    this.feeds.latest().subscribe({ next: (item) => {
          |      this.html = this.sanitizer.bypassSecurityTrustHtml(item.body);
          |    }});
          |  }
          |}
          |""".stripMargin,
            "feed.component.ts"
          ).moreCode(
            """
          |import { Injectable } from '@angular/core';
          |import { HttpClient } from '@angular/common/http';
          |@Injectable({ providedIn: 'root' })
          |export class FeedService {
          |  constructor(private http: HttpClient) {}
          |  latest() { return this.http.get('/api/feed').pipe(map((r) => r.items)); }
          |}
          |""".stripMargin,
            "feed.service.ts"
          ))
          cpg.tag.name("service-ingress").parameter.name.l.sorted shouldBe List("item", "r")
          cpg.tag.name("service-ingress").call.code.l shouldBe empty
          flows(cpg, "framework-output", "service-ingress") should be > 0
      }

      // A callback after a map is a source only when the map returns something built from its
      // input; a constant breaks the chain for everything downstream (AppThreat/chen#370).
      "not source the callback after a map that returns a constant" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |import { map, of, switchMap, tap } from 'rxjs';
          |@Component({ selector: 'app-mc', template: '' })
          |export class MapConstantComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted = '';
          |  ngOnInit(): void {
          |    this.route.queryParamMap.pipe(
          |      map(() => '<p>route changed</p>'),
          |      tap((banner) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(banner); })
          |    ).subscribe();
          |    this.route.queryParamMap.pipe(
          |      map((params) => params.get('q') ?? ''),
          |      tap((kept) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(kept); })
          |    ).subscribe();
          |    this.route.queryParamMap.pipe(
          |      switchMap(() => of('<p>switched</p>')),
          |      tap((switched) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(switched); })
          |    ).subscribe();
          |  }
          |}
          """.stripMargin,
            "map-constant.component.ts"
          ))
          val params = cpg.tag.name("framework-input").parameter.name.l
          params should not contain "banner"
          params should not contain "switched"
          params.sorted shouldBe List("kept", "params")
      }

      "not carry a service response through a map that returns a constant" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { SaverService } from './saver.service';
          |@Component({ selector: 'app-c', template: '' })
          |export class CComponent {
          |  private readonly saver = inject(SaverService);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted = '';
          |  go(): void {
          |    this.saver.save().subscribe((result) => {
          |      this.trusted = this.sanitizer.bypassSecurityTrustHtml(String(result));
          |    });
          |    this.saver.savePlain().subscribe((plain) => {
          |      this.trusted = this.sanitizer.bypassSecurityTrustHtml(String(plain));
          |    });
          |  }
          |}
          """.stripMargin,
            "c.component.ts"
          ).moreCode(
            """
          |import { HttpClient } from '@angular/common/http';
          |import { Injectable, inject } from '@angular/core';
          |import { map } from 'rxjs';
          |@Injectable({ providedIn: 'root' })
          |export class SaverService {
          |  private readonly http = inject(HttpClient);
          |  save() { return this.http.post('/api/notes', {}).pipe(map(() => undefined)); }
          |  savePlain() { return this.http.post('/api/notes', {}); }
          |}
          """.stripMargin,
            "saver.service.ts"
          ))
          val params = cpg.tag.name("service-ingress").parameter.name.l
          params should not contain "result"
          params.sorted shouldBe List("plain")
      }

      "not source a DOM sink from a fetch piped through a constant map" in {
          val cpg = tagged(code(
            """
          |import { map, from, tap } from 'rxjs';
          |const page = fetch('/api/pages/first');
          |from(page).pipe(map(() => '<p>loaded</p>'), tap((banner) => { document.body.innerHTML = banner; })).subscribe();
          |from(page).pipe(map((p) => p.url), tap((kept) => { document.body.innerHTML = kept; })).subscribe();
          """.stripMargin,
            "plain.ts"
          ))
          // the derived tap still closes a flow; the constant one must not source `banner`
          cpg.tag.name("service-ingress").parameter.name.l should not contain "banner"
          flows(cpg, "xss", "service-ingress") should be > 0
          val sources    = cpg.tag.name("service-ingress").parameter.l
          val bannerSink = cpg.call.code(".*innerHTML = banner.*").l
          bannerSink.iterator.reachableByFlows(sources.iterator).size shouldBe 0
          val keptSink = cpg.call.code(".*innerHTML = kept.*").l
          keptSink.iterator.reachableByFlows(sources.iterator).size should be > 0
      }

      // Derivation through two locals, a zero-parameter callback closing over the route read,
      // and switchMapTo, which discards its input, breaking the chain.
      "follow derivations through two locals and captured reads; switchMapTo breaks the chain" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |import { map, of, switchMapTo, tap } from 'rxjs';
          |@Component({ selector: 'app-dv', template: '' })
          |export class DerivedComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted = '';
          |  ngOnInit(): void {
          |    this.route.queryParamMap.pipe(
          |      map((x) => { const a = x; const b = a.get('q') ?? ''; return b; }),
          |      tap((twoLocal) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(twoLocal); })
          |    ).subscribe();
          |    const captured = this.route.snapshot.queryParamMap.get('q') ?? '';
          |    this.route.queryParamMap.pipe(
          |      map(() => captured),
          |      tap((closedOver) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(closedOver); })
          |    ).subscribe();
          |    this.route.queryParamMap.pipe(
          |      map((x) => x.get('q') ?? ''),
          |      switchMapTo(of('<p>fixed</p>')),
          |      tap((switchedAway) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(switchedAway); })
          |    ).subscribe();
          |  }
          |}
          """.stripMargin,
            "derived.component.ts"
          ))
          val params = cpg.tag.name("framework-input").parameter.name.l
          params should contain("twoLocal")
          params should contain("closedOver")
          params should not contain "switchedAway"
      }

      "carry service responses combined by forkJoin to the subscriber" in {
          val cpg = tagged(code(
            """
          |import { Component } from '@angular/core';
          |import { forkJoin } from 'rxjs';
          |import { ProductService } from './product.service';
          |@Component({ selector: 'app-s', template: '' })
          |export class SComponent {
          |  constructor (private readonly productService: ProductService) {}
          |  load () {
          |    const products = this.productService.search('')
          |    const counts = this.productService.counts()
          |    forkJoin([counts, products]).subscribe({
          |      next: ([counts, products]) => { this.render(products) }
          |    })
          |  }
          |  render (p) {}
          |}
          |""".stripMargin,
            "s.component.ts"
          ).moreCode(
            """
          |import { Injectable } from '@angular/core';
          |import { HttpClient } from '@angular/common/http';
          |@Injectable({ providedIn: 'root' })
          |export class ProductService {
          |  constructor (private readonly http: HttpClient) {}
          |  search (q: string) { return this.http.get(`/rest/products/search?q=${q}`) }
          |  counts () { return this.http.get('/api/counts') }
          |}
          |""".stripMargin,
            "product.service.ts"
          ))
          // the callback that destructures the combined values reuses the outer names; the outer
          // `products` is still the service call's result
          cpg.tag.name("service-ingress").parameter.method.filename.l should contain(
            "s.component.ts"
          )
      }

      "tag Renderer2 and @HostListener('window:message') boundaries, and sanitize() as a sanitiser" in {
          val cpg = tagged(code(
            """
          |import { Component, HostListener, Renderer2, ElementRef, SecurityContext } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |@Component({ selector: 'app-m', template: '' })
          |export class MComponent {
          |  constructor(private r: Renderer2, private el: ElementRef, private s: DomSanitizer) {}
          |  @HostListener('window:message', ['$event'])
          |  onMessage(event: MessageEvent) {
          |    this.r.setProperty(this.el.nativeElement, 'innerHTML', event.data);
          |    const clean = this.s.sanitize(SecurityContext.HTML, event.data);
          |  }
          |}
          |""".stripMargin,
            "m.component.ts"
          ))
          cpg.tag.name("framework-input").parameter.name.l shouldBe List("event")
          cpg.tag.name("xss").call.name.l shouldBe List("setProperty")
          cpg.tag.name("sanitizer-xss").call.name.l shouldBe List("sanitize")
          flows(cpg, "framework-output") should be > 0
      }

      "tag model() signal inputs like input()" in {
          val cpg = tagged(code(
            """
          |import { Component, model } from '@angular/core';
          |@Component({ selector: 'app-n', template: '' })
          |export class NComponent {
          |  notes = model('');
          |  read() { return this.notes(); }
          |}
          |""".stripMargin,
            "n.component.ts"
          ))
          cpg.tag.name("framework-input").member.name.l shouldBe List("notes")
          cpg.tag.name("framework-input").call.code.l shouldBe List("this.notes")
      }

      "resolve a call into the project's own injected service to the service's method" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |import { ProductService } from './product.service';
          |@Component({ selector: 'app-p', template: '' })
          |export class PComponent {
          |  private route = inject(ActivatedRoute);
          |  constructor(private products: ProductService) {}
          |  ngOnInit() { this.products.feed(this.route.snapshot.queryParams.src); }
          |}
          |""".stripMargin,
            "p.component.ts"
          ).moreCode(
            """
          |import { Injectable, inject } from '@angular/core';
          |import { HttpClient } from '@angular/common/http';
          |@Injectable({ providedIn: 'root' })
          |export class ProductService {
          |  private http = inject(HttpClient);
          |  feed(src: string) { return this.http.get(src); }
          |}
          |""".stripMargin,
            "product.service.ts"
          ))
          val feed = cpg.call.nameExact("feed").l
          feed.callee(using NoResolve).fullName.l.exists(_.contains("ProductService")) shouldBe true
          flows(cpg, "http-client") should be > 0
      }

      "tag resource URLs, form changes, host metadata handlers and navigateByUrl" in {
          val cpg = tagged(code(
            """
          |import { Component, inject, input } from '@angular/core';
          |import { httpResource } from '@angular/common/http';
          |import { FormControl } from '@angular/forms';
          |import { Router } from '@angular/router';
          |@Component({
          |  selector: 'app-r',
          |  template: '',
          |  host: { '(window:message)': 'onMessage($event)' }
          |})
          |export class RComponent {
          |  private router = inject(Router);
          |  cdn = input('');
          |  id = input('');
          |  item = httpResource(() => this.cdn() + '/items.json');
          |  query = httpResource(() => '/api/items?id=' + this.id());
          |  q = new FormControl('');
          |  ngOnInit() { this.q.valueChanges.subscribe(v => this.router.navigateByUrl(v)); }
          |  onMessage(e: MessageEvent) { this.router.navigateByUrl('/home'); }
          |}
          |""".stripMargin,
            "r.component.ts"
          ))
          // a host the component is configured with decides the target, a value in the query not
          cpg.tag.name("http-client").call.code.l shouldBe List("this.cdn()")
          (cpg.tag.name("framework-input").parameter.name.l should contain).allOf("v", "e")
          cpg.tag.name("redirect").call.code.l shouldBe List("this.router.navigateByUrl(v)")
      }
  }

  "Angular templates" should {
      "treat bindings as sanitised, reach a bypassing pipe, and tag links and ngModel fields" in {
          val cpg = tagged(code(
            """
          |import { Component, input, inject, Pipe } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |@Pipe({ name: 'safeHtml' })
          |export class SafeHtmlPipe {
          |  private sanitizer = inject(DomSanitizer);
          |  transform(value: string) { return this.sanitizer.bypassSecurityTrustHtml(value); }
          |}
          |@Component({ selector: 'app-e', templateUrl: './e.component.html', imports: [SafeHtmlPipe] })
          |export class EComponent {
          |  readonly caption = input('');
          |  readonly note = input('');
          |  readonly partner = input('');
          |  term = '';
          |  preview() { document.getElementById('p')!.innerHTML = this.term; }
          |}
          |""".stripMargin,
            "src/app/e.component.ts"
          ).moreCode(
            """<figure>
          |  <figcaption [innerHTML]="caption() | safeHtml"></figcaption>
          |  <p [innerHTML]="note()"></p>
          |  <a [href]="partner()">Partner</a>
          |  <svg><image [attr.href]="partner()" /></svg>
          |  <input [(ngModel)]="term" />
          |</figure>
          |""".stripMargin,
            "src/app/e.component.html"
          ))
          // the pipe is its class's transform; a plain [innerHTML] binding is no sink
          cpg.call.nameExact("safeHtml").callee(using NoResolve).name.l should contain("transform")
          flows(cpg, "xss") should be > 0
          cpg.tag.name("xss").call.code.l.filter(_.contains("note")) shouldBe empty
          // a link the user clicks to another site is no redirect, nor an SVG image's href
          cpg.tag.name("redirect").call.l shouldBe empty
          // ngModel writes the field with what the user typed
          cpg.tag.name("framework-input").call.code.l should contain("this.term")
      }
  }

  "Vue stores and composables" should {
      "carry a value through a Pinia setup store and a composable's derivation" in {
          val cpg = tagged(code(
            """
          |import { defineStore } from 'pinia';
          |import { ref, computed } from 'vue';
          |export const useSearchStore = defineStore('search', () => {
          |  const term = ref('');
          |  const highlighted = computed(() => `<mark>${term.value}</mark>`);
          |  function setTerm(v) { term.value = v; }
          |  return { term, highlighted, setTerm };
          |});
          |""".stripMargin,
            "src/stores/search.ts"
          ).moreCode(
            """
          |import { computed } from 'vue';
          |import { useRoute } from 'vue-router';
          |export function useQueryParam(name) {
          |  const route = useRoute();
          |  return computed(() => route.query[name]);
          |}
          |""".stripMargin,
            "src/composables/query.ts"
          ).moreCode(
            """
          |import { useRoute } from 'vue-router';
          |import { useSearchStore } from '../stores/search';
          |import { useQueryParam } from '../composables/query';
          |const route = useRoute();
          |const store = useSearchStore();
          |store.setTerm(route.query.q);
          |const tab = useQueryParam('tab');
          |export function render(el) { el.innerHTML = store.highlighted; el.outerHTML = tab.value; }
          |""".stripMargin,
            "src/views/search.ts"
          ))
          cpg.call.nameExact("useSearchStore").callee(using NoResolve).isMethod.l should not be empty
          cpg.call.nameExact("setTerm").callee(using NoResolve).isMethod.fullName.l
              .exists(_.contains("stores/search.ts")) shouldBe true
          cpg.call.nameExact("useQueryParam").callee(using NoResolve).fullName.l
              .exists(_.contains("composables/query.ts")) shouldBe true
          // the store's derived state is a source because setTerm is called with the route query
          cpg.tag.name("framework-input").call.code.l.exists(
            _.startsWith("computed(() => `<mark>")
          ) shouldBe true
      }
  }

  "React and Next.js" should {
      "tag server functions, form actions and request readers" in {
          val cpg = tagged(code(
            """
          |'use server';
          |import { cookies, headers } from 'next/headers';
          |import { redirect } from 'next/navigation';
          |export async function save(formData) {
          |  const next = formData.get('next');
          |  const theme = (await cookies()).get('theme');
          |  redirect(next);
          |}
          |""".stripMargin,
            "app/actions.ts"
          ))
          cpg.tag.name("framework-input").parameter.name.l shouldBe List("formData")
          cpg.tag.name("framework-input").call.name.l shouldBe List("cookies")
          cpg.tag.name("redirect").call.code.l shouldBe List("redirect(next)")
          flows(cpg, "redirect") should be > 0
      }

      "tag request readers and redirects imported under another name" in {
          val cpg = tagged(code(
            """
          |'use server';
          |import { cookies as jar } from 'next/headers';
          |import { redirect as go } from 'next/navigation';
          |export async function save(formData) {
          |  const next = formData.get('next');
          |  const theme = (await jar()).get('theme');
          |  go(next);
          |}
          |""".stripMargin,
            "app/actions.ts"
          ))
          cpg.tag.name("framework-input").call.name.l shouldBe List("jar")
          cpg.tag.name("redirect").call.code.l shouldBe List("go(next)")
      }

      "tag a navigation through a hook result called in a nested handler" in {
          val cpg = tagged(code(
            """
          |import { useNavigate, useSearchParams } from 'react-router-dom';
          |export default function Go() {
          |  const [params] = useSearchParams();
          |  const navigate = useNavigate();
          |  const to = params.get('to');
          |  function go() { navigate(to); }
          |  function home() { navigate('/home'); }
          |  return <button onClick={go}>go</button>;
          |}
          |""".stripMargin,
            "go.jsx"
          ))
          cpg.tag.name("redirect").call.code.l shouldBe List("navigate(to)")
          flows(cpg, "redirect") should be > 0
      }

      "make useActionState's state the action's return value" in {
          val cpg = tagged(code(
            """
          |import { useActionState } from 'react';
          |async function save(prev, formData) { return String(formData.get('sig')); }
          |export default function Profile() {
          |  const [sig, action] = useActionState(save, '');
          |  return <div dangerouslySetInnerHTML={{ __html: sig }} />;
          |}
          |""".stripMargin,
            "profile.jsx"
          ))
          cpg.tag.name("framework-input").parameter.name.l should contain("formData")
          cpg.tag.name("framework-input").identifier.name.l should contain("sig")
      }

      "resolve useLoaderData to the loader its type argument names" in {
          val cpg = tagged(code(
            """
          |import { useLoaderData } from 'react-router';
          |export async function previewLoader({ request }) {
          |  const url = new URL(request.url);
          |  return { draft: url.searchParams.get('draft') ?? '' };
          |}
          |export function Preview() {
          |  const { draft } = useLoaderData<typeof previewLoader>();
          |  return <div dangerouslySetInnerHTML={{ __html: draft }} />;
          |}
          |""".stripMargin,
            "preview.tsx"
          ).moreCode(
            """
          |import { createBrowserRouter } from 'react-router';
          |import { Preview, previewLoader } from './preview';
          |export const router = createBrowserRouter([
          |  { path: '/preview', loader: previewLoader, Component: Preview }
          |]);
          |""".stripMargin,
            "router.tsx"
          ))
          // the hook is resolved to the loader: the engine carries the loader's return value out
          val hook = cpg.call.nameExact("useLoaderData").l.head
          hook.methodFullName shouldBe "preview.tsx::program:previewLoader"
          flows(cpg, "framework-output") should be > 0
      }

      "tag history state read off useLocation" in {
          val cpg = tagged(code(
            """
          |import { useLocation } from 'react-router';
          |export function Go() {
          |  const location = useLocation();
          |  const state = location.state;
          |  return <button onClick={() => window.open(state.returnTo)}>go</button>;
          |}
          |""".stripMargin,
            "go.jsx"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("location.state")
      }

      "neutralise members a zod validateSearch schema types as a number" in {
          val cpg = tagged(code(
            """
          |import { createFileRoute } from '@tanstack/react-router';
          |import { z } from 'zod';
          |const searchSchema = z.object({
          |  q: z.string().catch(''),
          |  page: z.number().int().positive().catch(1),
          |});
          |export const Route = createFileRoute('/search')({
          |  validateSearch: searchSchema,
          |});
          |function SearchComponent() {
          |  const search = Route.useSearch();
          |  const page = search.page;
          |  const q = search.q;
          |  return <div>{q}</div>;
          |}
          |""".stripMargin,
            "search.tsx"
          ))
          // a number carries nothing to inject; a string schema neutralises nothing
          cpg.tag.name("predicate").call.code.l shouldBe List("search.page")
      }
  }

  "Vue, Nuxt and Nitro" should {
      "tag the Options API route and props, guards and external navigation" in {
          val cpg = tagged(code(
            """
          |import { defineComponent } from 'vue';
          |import { createRouter } from 'vue-router';
          |export default defineComponent({
          |  props: ['title'],
          |  methods: {
          |    show() { return this.$route.query.msg + this.title; }
          |  }
          |});
          |const router = createRouter({ routes: [] });
          |router.beforeEach((to, from) => { window.location.href = to.query.next; });
          |""".stripMargin,
            "legacy.js"
          ))
          val inputs = cpg.tag.name("framework-input").call.code.l
          (inputs should contain).allOf(
            "this.$route",
            "this.$route.query",
            "this.$route.query.msg",
            "this.title"
          )
          cpg.tag.name("framework-input").parameter.name.l should contain("to")
          flows(cpg, "redirect") should be > 0
      }

      "tag h3 readers and sinks in a Nitro handler" in {
          val cpg = tagged(code(
            """
          |export default defineEventHandler(async (event) => {
          |  const { url, next } = getQuery(event);
          |  const data = await $fetch(url);
          |  const item = await useStorage().getItem(next);
          |  if (!data) return sendRedirect(event, next);
          |  return `<p>${data}</p>`;
          |});
          |""".stripMargin,
            "server/api/proxy.get.ts"
          ))
          cpg.tag.name("framework-input").call.name.l should contain("getQuery")
          cpg.tag.name("ssrf").identifier.map(i => s"${i.name} ${i.inCall.code.head}").l shouldBe
              List("url $fetch(url)")
          cpg.tag.name("file-io").call.name.l shouldBe List("getItem")
          cpg.tag.name("redirect").call.name.l shouldBe List("sendRedirect")
          cpg.ret.where(_.tag.name("xss")).code.l shouldBe List("return `<p>${data}</p>`")
      }

      "resolve inject to the callback behind provide's computed value" in {
          val cpg = tagged(code(
            """
          |import { computed, provide, useRoute } from 'vue-router';
          |import { AnnouncementKey } from './keys';
          |export default {
          |  setup() {
          |    const route = useRoute();
          |    const announcement = computed(() => String(route.query.announce ?? ''));
          |    provide(AnnouncementKey, announcement);
          |  }
          |}
          |""".stripMargin,
            "app.vue"
          ).moreCode(
            """
          |import { inject } from 'vue';
          |import { AnnouncementKey } from './keys';
          |export default {
          |  setup() {
          |    const announcement = inject(AnnouncementKey, '');
          |    return { announcement };
          |  }
          |}
          |""".stripMargin,
            "bar.vue"
          ))
          val injectCall = cpg.call.nameExact("inject").l.head
          injectCall.methodFullName should endWith("setup:anonymous")
      }

      "resolve a Nitro runTask call to the task file's run method" in {
          val cpg = tagged(code(
            """
          |export default defineEventHandler(async (event) => {
          |  const body = await readBody(event);
          |  const { result } = await runTask('db:reindex', { payload: { index: body.index } });
          |  return { result };
          |});
          |""".stripMargin,
            "server/api/admin/reindex.post.ts"
          ).moreCode(
            """
          |import { execSync } from 'node:child_process';
          |export default defineTask({
          |  meta: { name: 'db:reindex' },
          |  run({ payload }) {
          |    const output = execSync(`./bin/reindex --index ${payload.index}`).toString();
          |    return { result: output };
          |  }
          |});
          |""".stripMargin,
            "server/tasks/db/reindex.ts"
          ))
          val runTaskCall = cpg.call.nameExact("runTask").l.head
          runTaskCall.methodFullName shouldBe "server/tasks/db/reindex.ts::program:run"
          flows(cpg, "shell-exec") should be > 0
      }
  }

  "Data functions" should {
      "keep a loader a route whose return value is no response" in {
          val cpg = tagged(code(
            """
          |import { useLoaderData } from 'react-router';
          |export async function loader({ params }) { return { id: params.id }; }
          |export default function Item() { const data = useLoaderData(); return <p>{data.id}</p>; }
          |""".stripMargin,
            "app/routes/item.tsx"
          ).moreCode(
            """
          |export async function loader({ params }) { return new Response(params.id); }
          |""".stripMargin,
            "app/routes/raw.tsx"
          ))
          cpg.tag.name("framework-route").method.filename.l.sorted shouldBe
              List("app/routes/item.tsx", "app/routes/raw.tsx")
          // a resource route (no component) answers the request with its return value
          cpg.tag.name("framework-data").method.filename.l shouldBe List("app/routes/item.tsx")
      }

      "carry h3 event.context fields a middleware set from the request" in {
          val cpg = tagged(code(
            """
          |export default defineEventHandler((event) => {
          |  event.context.tenant = getRequestHeader(event, 'x-tenant');
          |  event.context.region = 'eu';
          |});
          |""".stripMargin,
            "server/middleware/tenant.ts"
          ).moreCode(
            """
          |export default defineEventHandler(async (event) => {
          |  const tenant = event.context.tenant;
          |  const region = event.context.region;
          |  return $fetch(`https://${tenant}.internal/config`);
          |});
          |""".stripMargin,
            "server/api/config.get.ts"
          ).moreCode("""{ "dependencies": { "nuxt": "^4.0.0" } }""", "package.json"))
          val reads = cpg.call.code("event\\.context\\.(tenant|region)").filter(
            _.method.filename.contains("api")
          ).l
          reads.filter(_.code.endsWith("tenant")).tag.name.l should contain(
            "via:server/middleware/tenant.ts#3"
          )
          reads.filter(_.code.endsWith("region")).tag.name.l should not contain "framework-input"
      }
  }

  "Node.js on the server" should {
      "tag commands, files and SQL by binding, and leave bound parameters and basename alone" in {
          val cpg = tagged(code(
            """
          |import { exec } from 'node:child_process';
          |import { promisify } from 'node:util';
          |import { readFile } from 'node:fs/promises';
          |import { basename, join } from 'node:path';
          |import pg from 'pg';
          |const run = promisify(exec);
          |const pool = new pg.Pool();
          |export async function handler(req) {
          |  await run(`ping ${req.host}`);
          |  await readFile(join('/srv', basename(req.file)));
          |  await pool.query(`select * from t where a = '${req.a}'`);
          |  await pool.query('select * from t where a = $1', [req.a]);
          |}
          |""".stripMargin,
            "lib/server.ts"
          ))
          cpg.tag.name("shell-exec").call.code.l shouldBe List("run(`ping ${req.host}`)")
          cpg.tag.name("file-io").call.name.l shouldBe List("readFile")
          cpg.tag.name("sanitizer-file-io").call.name.l shouldBe List("basename")
          cpg.tag.name("sql").call.code.l shouldBe List(
            "pool.query(`select * from t where a = '${req.a}'`)"
          )
      }

      "bind CommonJS requires named like their package, and destructured ones, as imports do" in {
          val cpg = tagged(code(
            """
          |const express = require('express');
          |const axios = require('axios');
          |const fs = require('fs');
          |const { exec } = require('child_process');
          |const app = express();
          |app.get('/proxy', async (req, res) => {
          |  const r = await axios.get(req.query.url);
          |  fs.readFile(req.query.file, () => {});
          |  exec(req.query.cmd);
          |  res.send(r.data);
          |});
          |""".stripMargin,
            "server.js"
          ).moreCode(
            """{ "name": "p", "dependencies": { "express": "^4.21.0", "axios": "^1.7.0" } }""",
            "package.json"
          ).moreCode(
            """{ "bomFormat": "CycloneDX", "components": [ { "purl": "pkg:npm/axios@1.7.9" } ] }""",
            "bom.json"
          ))
          cpg.tag.name("service-ingress").call.code.l should contain(
            "axios.get(req.query.url)"
          )
          // the request's URL is the sink, so it carries the purl
          cpg.call.nameExact("get").code("axios.*").argument(1).flatMap(
            _.tag.name("pkg:npm/.*|http-client").name
          ).l.sorted shouldBe List("http-client", "pkg:npm/axios@1.7.9")
          cpg.tag.name("file-io").call.code.l should contain(
            "fs.readFile(req.query.file, () => {})"
          )
          cpg.tag.name("shell-exec").call.code.l shouldBe List("exec(req.query.cmd)")
      }

      "tag functions imported or required under another name" in {
          val cpg = tagged(code(
            """
          |import { exec as sh } from 'node:child_process';
          |import { promisify } from 'node:util';
          |import { promises as fsp } from 'node:fs';
          |import { basename as base, join } from 'node:path';
          |import { ofetch as fetchIt } from 'ofetch';
          |const run = promisify(sh);
          |export async function handler(req) {
          |  sh(req.cmd);
          |  await run(`ping ${req.host}`);
          |  await fsp.readFile(join('/srv', base(req.file)));
          |  await fetchIt(req.url);
          |}
          |""".stripMargin,
            "lib/server.ts"
          ).moreCode(
            """
          |const { execSync: shell } = require('child_process');
          |module.exports = (req) => shell(req.cmd);
          |""".stripMargin,
            "lib/legacy.js"
          ))
          cpg.tag.name("shell-exec").call.code.l.sorted shouldBe
              List("run(`ping ${req.host}`)", "sh(req.cmd)", "shell(req.cmd)")
          cpg.tag.name("file-io").call.name.l shouldBe List("readFile")
          cpg.tag.name("sanitizer-file-io").call.name.l shouldBe List("base")
          cpg.call.nameExact("fetchIt").argument(1).tag.name.l should contain("http-client")
      }
  }

  "The controller file heuristic" should {
      "leave an API client alone in a frontend repo that carries a mock server" in {
          val cpg = tagged(code(
            """
          |import express from 'express';
          |express().listen(3000);
          |""".stripMargin,
            "mock-server.ts"
          ).moreCode(
            """
          |import { useState } from 'react';
          |export const x = useState;
          |""".stripMargin,
            "app.tsx"
          ).moreCode(
            """
          |export function get(url) { return fetch('/api' + url); }
          |""".stripMargin,
            "lib/api-client.ts"
          ).moreCode(
            """
          |export function list(req, res) { res.send(req.query.q); }
          |""".stripMargin,
            "server/controllers/items-controller.ts"
          ))
          val inputs =
              cpg.tag.name("framework-input").parameter.map(p => s"${p.method.name}.${p.name}").l
          inputs should contain("list.req")
          inputs should not contain "get.url"
      }
  }

  "Package attribution" should {
      "name the npm package behind a sink with the purl the project's SBOM gives it" in {
          val cpg = tagged(code(
            """
          |import { Component, inject } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import axios from 'axios';
          |import { exec } from 'node:child_process';
          |@Component({ selector: 'app-p', template: '' })
          |export class PComponent {
          |  private route = inject(ActivatedRoute);
          |  private sanitizer = inject(DomSanitizer);
          |  load() {
          |    const q = this.route.snapshot.queryParams.q;
          |    this.html = this.sanitizer.bypassSecurityTrustHtml(q);
          |    axios.get(q);
          |    exec(q);
          |  }
          |}
          |""".stripMargin,
            "p.component.ts"
          ).moreCode(
            """{ "name": "p", "dependencies": { "@angular/core": "^20.3.0", "@angular/platform-browser": "^20.3.0", "axios": "~1.7.2" } }""",
            "package.json"
          ).moreCode(
            """{ "bomFormat": "CycloneDX", "components": [
              |  { "purl": "pkg:npm/%40angular/platform-browser@20.3.0" },
              |  { "purl": "pkg:npm/axios@1.7.9" }
              |] }""".stripMargin,
            "bom.json"
          ))
          cpg.tag.name("pkg:npm/.*").call.map(c =>
              s"${c.name} ${c.tag.name("pkg:npm/.*").name.head}"
          ).l shouldBe
              List(
                "bypassSecurityTrustHtml pkg:npm/%40angular/platform-browser@20.3.0",
                "get pkg:npm/axios@1.7.9"
              )
          // a request is attributed on its URL, the sink
          cpg.tag.name("pkg:npm/.*").identifier.map(i =>
              s"${i.inCall.code.head} ${i.tag.name("pkg:npm/.*").name.head}"
          ).l shouldBe
              List("axios.get(q) pkg:npm/axios@1.7.9")
          // a Node.js built-in is no package, and sources get no purl (it would make them sinks)
          cpg.tag.name("pkg:npm/.*").call.name.l should not contain "exec"
      }
  }

  "Svelte, Lit, jQuery and Ember" should {
      "tag SvelteKit's page state and redirect" in {
          val cpg = tagged(code(
            """
          |import { page } from '$app/state';
          |import { redirect } from '@sveltejs/kit';
          |export function go() {
          |  const next = page.url.searchParams.get('next');
          |  redirect(303, next);
          |}
          |""".stripMargin,
            "src/lib/go.ts"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("page.url.searchParams")
          cpg.tag.name("redirect").call.code.l shouldBe List("redirect(303, next)")
      }

      "tag SvelteKit's redirect and goto imported under another name" in {
          val cpg = tagged(code(
            """
          |import { page } from '$app/state';
          |import { redirect as bounce } from '@sveltejs/kit';
          |import { goto as visit } from '$app/navigation';
          |export function go() {
          |  const next = page.url.searchParams.get('next');
          |  visit(next);
          |  bounce(303, next);
          |}
          |""".stripMargin,
            "src/lib/go.ts"
          ))
          cpg.tag.name("redirect").call.code.l.sorted shouldBe
              List("bounce(303, next)", "visit(next)")
      }

      "resolve a route component's $props to the sibling load" in {
          val cpg = tagged(code(
            """
          |export const load = async ({ params, cookies }) => {
          |  const slug = params.slug;
          |  const motd = cookies.get('motd') ?? '';
          |  return { heading: `Post ${slug}`, motd };
          |};
          |""".stripMargin,
            "src/routes/posts/+page.server.ts"
          ).moreCode(
            """
          |<script>
          |let { data } = $props();
          |</script>
          |<p>{data.heading}</p>
          |<div>{@html data.motd}</div>
          |""".stripMargin,
            "src/routes/posts/+page.svelte"
          ))
          // the page's props are what `load` returned, member by member: `data.motd` holds the
          // cookie, `data.heading` the route parameter - each read says where it came from
          cpg.call.nameExact("$props").tag.name("framework-input").l shouldBe empty
          val reads = cpg.tag.name("framework-input").call
              .filter(_.method.filename.endsWith("+page.svelte")).l
          reads.map(_.code) should contain("data.motd")
          // from the request's cookies (line 2), returned as `motd` (line 5)
          (reads.find(_.code == "data.motd").get.tag.name.l should contain).allOf(
            "via:src/routes/posts/+page.server.ts#2",
            "via:src/routes/posts/+page.server.ts#5"
          )
          // the request's members are the sources in the handler, not the event as a whole
          (cpg.tag.name("framework-input").call.code.l should contain).allOf(
            "param1_0.params",
            "param1_0.cookies"
          )
      }

      "make a transformPageChunk callback's return value an HTML sink" in {
          val cpg = tagged(code(
            """
          |export const handle = async ({ event, resolve }) => {
          |  const lang = event.url.searchParams.get('lang') ?? 'en';
          |  return resolve(event, {
          |    transformPageChunk: ({ html }) => html.replace('%lang%', lang)
          |  });
          |};
          |""".stripMargin,
            "src/hooks.server.ts"
          ))
          cpg.tag.name("xss").call.code.l shouldBe List("html.replace('%lang%', lang)")
      }

      "tag Lit properties, unsafe directives and markup bindings" in {
          val cpg = tagged(code(
            """
          |import { LitElement, html } from 'lit';
          |import { property } from 'lit/decorators.js';
          |import { unsafeHTML } from 'lit/directives/unsafe-html.js';
          |export class Card extends LitElement {
          |  @property() content = '';
          |  render() { return html`<div>${unsafeHTML(this.content)}</div><p .innerHTML=${this.content}></p>`; }
          |}
          |""".stripMargin,
            "card.ts"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("this.content")
          cpg.tag.name("xss").call.name.l should contain("unsafeHTML")
      }

      "tag jQuery markup sinks and ajax responses" in {
          val cpg = tagged(code(
            """
          |function init() {
          |  const hash = location.hash;
          |  $(hash);
          |  $('#title').html(hash);
          |  $.globalEval(hash);
          |  $.ajax({ url: '/api/c', success: function (comments) { $('#c').html(comments); } });
          |  $(function () { console.log('ready'); });
          |}
          |""".stripMargin,
            "app.js"
          ))
          cpg.tag.name("xss").call.code.l.sorted shouldBe List(
            "$('#c').html(comments)",
            "$('#title').html(hash)",
            "$(hash)"
          )
          cpg.tag.name("code-execution").call.code.l shouldBe List("$.globalEval(hash)")
          cpg.tag.name("service-ingress").parameter.name.l shouldBe List("comments")
      }

      "tag Ember's htmlSafe and route model params" in {
          val cpg = tagged(code(
            """
          |import Route from '@ember/routing/route';
          |import { htmlSafe } from '@ember/template';
          |export default class PostRoute extends Route {
          |  model(params) { return htmlSafe(params.slug); }
          |}
          |""".stripMargin,
            "routes/post.js"
          ))
          cpg.tag.name("framework-input").parameter.name.l shouldBe List("params")
          cpg.tag.name("xss").call.name.l shouldBe List("htmlSafe")
      }
  }

  "TanStack Start and SolidStart" should {
      "take a server function's data as input, resolve its calls, and trust a guarding validator" in {
          val cpg = tagged(code(
            """
          |import { createServerFn } from '@tanstack/react-start'
          |import { readFile } from 'node:fs/promises'
          |const SLUG = /^[a-z-]+$/
          |export const fetchPost = createServerFn({ method: 'GET' })
          |  .validator((id: string) => id)
          |  .handler(async ({ data: postId }) => fetch(`/api/posts/${postId}`))
          |export const getGuide = createServerFn({ method: 'GET' })
          |  .validator((slug: string) => {
          |    if (!SLUG.test(slug)) throw new Error('unknown')
          |    return slug
          |  })
          |  .handler(async ({ data }) => readFile(`guides/${data}.md`, 'utf8'))
          |""".stripMargin,
            "src/server/posts.ts"
          ).moreCode(
            """
          |import { createFileRoute } from '@tanstack/react-router'
          |import { fetchPost } from '~/server/posts'
          |export const Route = createFileRoute('/posts/$postId')({
          |  loader: ({ params }) => fetchPost({ data: params.postId }),
          |})
          |""".stripMargin,
            "src/routes/posts.$postId.tsx"
          ).moreCode(
            """{ "dependencies": { "@tanstack/react-start": "1.168.0" } }""",
            "package.json"
          ))
          cpg.call.nameExact("fetchPost").callee(using NoResolve).isMethod.filename.l should contain(
            "src/server/posts.ts"
          )
          // `{ data: postId }` binds `postId`
          cpg.identifier.nameExact("postId").tag.name.l should contain("http-client")
          flows(cpg, "http-client") should be > 0
          cpg.tag.name("sanitizer").call.code.l should contain("param1_1.data")
      }

      "serve an SVG built from the query as markup, and redirect to a href" in {
          val cpg = tagged(code(
            """
          |import { createFileRoute, redirect } from '@tanstack/react-router'
          |export const Route = createFileRoute('/api/badge')({
          |  server: {
          |    handlers: {
          |      GET: ({ request }) => {
          |        const label = new URL(request.url).searchParams.get('label')
          |        if (!label) throw redirect({ href: new URL(request.url).searchParams.get('next') })
          |        return new Response(`<svg><text>${label}</text></svg>`, { headers: { 'content-type': 'image/svg+xml' } })
          |      },
          |    },
          |  },
          |})
          |""".stripMargin,
            "src/routes/api/badge.ts"
          ).moreCode(
            """{ "dependencies": { "@tanstack/react-start": "1.168.0" } }""",
            "package.json"
          ))
          flows(cpg, "xss") should be > 0
          cpg.tag.name("redirect").call.name.l should contain("redirect")
      }

      "read a Solid signal through its getter, and answer API routes" in {
          val cpg = tagged(code(
            """
          |import { createSignal, onMount } from 'solid-js'
          |export default function Embed() {
          |  const [html, setHtml] = createSignal('')
          |  onMount(() => {
          |    window.addEventListener('message', (event) => setHtml(String(event.data.html)))
          |  })
          |  return <div innerHTML={html()} />
          |}
          |""".stripMargin,
            "src/components/Embed.tsx"
          ).moreCode(
            """
          |import type { APIEvent } from '@solidjs/start/server'
          |export function GET({ params }: APIEvent) {
          |  return new Response(`<h1>${params.title}</h1>`, { headers: { 'Content-Type': 'text/html' } })
          |}
          |""".stripMargin,
            "src/routes/api/og/[title].ts"
          ).moreCode(
            """{ "dependencies": { "@solidjs/start": "1.3.5", "solid-js": "1.9.0" } }""",
            "package.json"
          ))
          cpg.tag.name("framework-input").call.code.l should contain("html()")
          cpg.method.nameExact("GET").parameter.tag.name.l should contain("framework-input")
          flows(cpg, "xss") should be > 1
      }
  }

  "Pages router responses" should {
      "redirect to a returned destination, send JSON as the response, and keep fixed headers as no output" in {
          val cpg = tagged(code(
            """
          |export const getServerSideProps = async (context) => {
          |  const destination = context.query.url
          |  console.info('out', { destination })
          |  return { redirect: { destination, permanent: false } }
          |}
          |export default function Out() { return null }
          |""".stripMargin,
            "pages/out.tsx"
          ).moreCode(
            """
          |export default function handler(req, res) {
          |  res.setHeader('X-Content-Type-Options', 'nosniff')
          |  res.status(200).json({ q: req.query.q })
          |}
          |""".stripMargin,
            "pages/api/echo.ts"
          ).moreCode("""{ "dependencies": { "next": "15.5.0" } }""", "package.json"))
          cpg.tag.name("redirect").identifier.lineNumber.l.map(_.intValue) shouldBe List(5)
          // res.json(x) writes the response body of an API handler; a header set only with
          // literals writes what the code says and stays no output
          cpg.tag.name("framework-output").call
              .filter(_.file.name.headOption.contains("pages/api/echo.ts"))
              .code.l shouldBe List("res.status(200).json({ q: req.query.q })")
      }
  }

  "rxjs and Promise chains that switch to another producer" should {

      "make the request a switchMap callback returns the origin of what follows" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { HttpClient } from '@angular/common/http';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |import { switchMap, tap } from 'rxjs';
          |@Component({ selector: 'app-sw', template: '' })
          |export class SwComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly http = inject(HttpClient);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted: any = '';
          |  ngOnInit(): void {
          |    this.route.paramMap.pipe(switchMap(() => this.http.get<string>('/api/x')), tap((resp) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(resp); })).subscribe();
          |    this.route.paramMap.pipe(switchMap(() => this.http.get<string>('/api/y'))).subscribe((resp2) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(resp2); });
          |    this.route.paramMap.pipe(switchMap((p) => this.http.get<string>('/api/z/' + p.get('id')))).subscribe((resp3) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(resp3); });
          |  }
          |}
          """.stripMargin,
            "sw.component.ts"
          ))
          cpg.tag.name("service-ingress").parameter.name.l.sorted shouldBe List(
            "resp",
            "resp2",
            "resp3"
          )
          // a callback that ignores the route's value ends its chain: what follows is the
          // response alone; one that builds the request from it keeps the route as a source
          cpg.tag.name("framework-input").parameter.name.l should contain noneOf ("resp", "resp2")
          cpg.tag.name("framework-input").parameter.name.l should contain("resp3")
      }

      "make the request a then callback returns the origin of the next links" in {
          val cpg = tagged(code(
            """
          |fetch('/api/a').then(() => fetch('/api/b')).then((r) => r.text()).then((body) => { document.body.innerHTML = body; });
          |fetch('/api/c').then(() => 'fixed').then((constant) => { document.body.innerHTML = constant; });
          """.stripMargin,
            "then.ts"
          ))
          cpg.tag.name("service-ingress").parameter.name.l.sorted shouldBe List("body", "r")
      }

      "treat a map to a captured constant, a constant field or mapTo as a constant" in {
          val cpg = tagged(code(
            """
          |import { Component, OnInit, inject } from '@angular/core';
          |import { DomSanitizer } from '@angular/platform-browser';
          |import { ActivatedRoute } from '@angular/router';
          |import { map, mapTo, tap } from 'rxjs';
          |@Component({ selector: 'app-mc', template: '' })
          |export class MapConstComponent implements OnInit {
          |  private readonly route = inject(ActivatedRoute);
          |  private readonly sanitizer = inject(DomSanitizer);
          |  trusted: any = '';
          |  private readonly banner = '<p>fixed</p>';
          |  private copied = '';
          |  ngOnInit(): void {
          |    const fixed = '<p>fixed</p>';
          |    const read = this.route.snapshot.queryParamMap.get('b');
          |    this.copied = this.route.snapshot.queryParamMap.get('c') ?? '';
          |    this.route.queryParamMap.pipe(map(() => fixed), tap((viaLocal) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(viaLocal); })).subscribe();
          |    this.route.queryParamMap.pipe(map(() => this.banner), tap((viaField) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(viaField); })).subscribe();
          |    this.route.queryParamMap.pipe(mapTo('<p>x</p>'), tap((viaMapTo) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(viaMapTo); })).subscribe();
          |    this.route.queryParamMap.pipe(map(() => read), tap((viaRead) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(viaRead); })).subscribe();
          |    this.route.queryParamMap.pipe(map(() => this.copied), tap((viaCopied) => { this.trusted = this.sanitizer.bypassSecurityTrustHtml(viaCopied); })).subscribe();
          |  }
          |}
          """.stripMargin,
            "mc.component.ts"
          ))
          val sourced = cpg.tag.name("framework-input").parameter.name.l
          sourced should contain noneOf ("viaLocal", "viaField", "viaMapTo")
          // a captured read and a field assigned URL data still carry it
          (sourced should contain).allOf("viaRead", "viaCopied")
      }
  }
end JsFrameworkRecognizersTest
