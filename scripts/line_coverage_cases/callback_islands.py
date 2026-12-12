"""Line coverage checks for callback islands."""

import copy

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def closed_retained_callback_island_fixture(self, record=False, fault=None):
        if record:
            old=['fn inventory(input: &[Row]) -> Vec<Row> {','    input.iter()',
                 '        .map(|row| Row {','            name: row.name.clone(),',
                 '        })','        .collect()','}']
        else:
            old=['fn inventory(input: &[Row]) -> Result<Vec<Row>> {','    input.iter()',
                 '        .map(|row| {','            let note = fetch(row).with_context(|| format!("missing"))?;',
                 '            let values = row.values.iter().map(|value| clone_value(value)).collect();',
                 '            Ok((row.name.clone(), note, values))','        })','        .collect()','}']
        added=['        .filter(|row| {','            visible(row)','        })']
        new=old[:2]+added+old[2:];sources=[old,new];documents=[]
        for side,source in enumerate(sources):
            mapper=3+3*side;ending=(5 if record else 7)+3*side;members=[]
            for copy_number,state in enumerate((1,0),1):
                root=f'_RNvCs{copy_number}_7example9inventory'
                selected=('_RNC'+root[2:]+('s_' if side else '')+'0B3_')
                def row(line,start,end,count=state):return [line,start,line,end,count,0,0,0]
                def owner(name,count,regions):return dict(name=name,count=count,filenames=['/src/example.rs'],regions=regions,branches=[],mcdc_records=[])
                members.append(owner(root,state,[row(1,1,source[0].index('{')+1),row(len(source),1,2)]))
                if side:
                    opening=source[2].index('{')+1
                    members.append(owner('_RNC'+root[2:]+'0B3_',4*state,[row(3,opening,opening+1,4*state),
                        row(4,13,20,4*state),row(5,9,10,4*state)]))
                hits=3*state;raw=[]
                if record:
                    line=mapper+1;start=source[line-1].index('row.name')+1
                    raw.append(row(line,start,len(source[line-1]),hits))
                else:
                    opening=source[mapper-1].index('{')+1
                    raw.append(row(mapper,opening,opening+1,hits))
                    line=mapper+1;text=source[line-1]
                    raw.extend([row(line,13,16,hits),row(line,text.index('fetch')+1,text.index('fetch')+6,hits),
                        row(line,text.index('?')+1,text.index('?')+2,0),row(mapper+2,13,16,hits),row(mapper+3,13,15,hits)])
                    start=text.index('format!')+1
                    members.append(owner('_RNCNC'+root[2:]+('s_' if side else '')+'00B5_',0,[row(line,start,start+7,0)]))
                    line=mapper+2;start=source[line-1].index('clone_value')+1
                    members.append(owner('_RNCNC'+root[2:]+('s_' if side else '')+'0s_0B5_',2*state,[row(line,start,start+11,2*state)]))
                raw.append(row(ending,9,10,hits));members.append(owner(selected,hits,raw))
            documents.append(members)
        if fault=='missing-cold-descendant':
            documents[1]=[o for o in documents[1] if not (o['count']==0 and o['name'].startswith('_RNCNC'))]
        elif fault=='foreign-descendant':
            documents[1][2]['name']=documents[1][2]['name'].replace('9inventory','7another')
        elif fault=='lost-hot-mapper':
            for o in documents[1]:
                if o['name'].startswith('_RNC') and 's_0B3_' in o['name']:
                    o['count']=0
                    for r in o['regions']:r[4]=0
        elif fault=='lost-region':
            next(o for o in documents[1] if o['name'].startswith('_RNCNv') and 's_0B3_' in o['name'])['regions'][1][4]=0
        elif fault=='extra-touching-owner':
            extra=copy.deepcopy(documents[1][2]);extra['name']='foreign';documents[1].append(extra)
        elif fault=='changed-body':
            sources[1][6]=sources[1][6].replace('missing','changed')
        elif fault=='changed-receiver':sources[1][1]='    other.iter()'
        elif fault=='changed-signature':sources[1][0]=sources[1][0].replace('&[Row]','&[Other]')
        elif fault=='changed-lexical-role':sources[1][5]=sources[1][5].replace('.map(','.filter(')
        elif fault=='wrong-nested-ordinal':
            documents[1][2]['name']=documents[1][2]['name'].replace('s_00B5_','s_0s_0B5_')
        elif fault=='missing-filter':documents[1].pop(1)
        elif fault=='cold-filter':
            documents[1][1]['count']=0
            for r in documents[1][1]['regions']:r[4]=0
        counts=[]
        for members in documents:
            work=coverage._ObserverWork();counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [r for owner in members for r in owner['regions']],work),work)))
        if fault=='missing-da':counts[1]=[(n,c) for n,c in counts[1] if n!=7]
        def owners(base,head):
            for document,members in zip((base,head),documents):
                document['data'][0]['functions']=members
                document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
        return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=(
            {'example.rs':('\n'.join(sources[0])+'\n').encode()},
            {'example.rs':('\n'.join(sources[1])+'\n').encode()}))

    def named_record_child_callback_fixture(self, fault=None):
        old = [
            'fn inventory(input: &[Row]) -> Result<Vec<Row>> {',
            '    input.iter()',
            '        .map(|row| {',
            '            let values = row.values.iter()',
            '                .map(|value| Child {',
            '                    name: value.name.clone(),',
            '                    kind: value.kind.clone(),',
            '                })',
            '                .collect();',
            '            Ok(values)',
            '        })',
            '        .collect()',
            '}',
        ]
        new = old[:2] + ['        .filter(|row| {', '            visible(row)', '        })'] + old[2:]
        sources = [old, new]
        documents = []
        for side, source in enumerate(sources):
            members = []
            shift = 3 * side
            for copy_number, state in enumerate((1, 0), 1):
                root = f'_RNvCs{copy_number}_7example9inventory'
                ordinal = 's_' if side else ''
                def row(line, start, end, quantity):
                    return [line, start, line, end, quantity, 0, 0, 0]
                def owner(symbol, count, regions):
                    return dict(name=symbol, count=count, filenames=['/src/example.rs'],
                                regions=regions, branches=[], mcdc_records=[])
                prefix_start=source[2+shift].index('map')+1
                members.append(owner(root, state, [row(1, 1, source[0].index('{') + 1, state),
                    row(3+shift,prefix_start,prefix_start+3,4*state),row(len(source), 1, 2, state)]))
                if side:
                    opening = source[2].index('{') + 1
                    members.append(owner('_RNC' + root[2:] + '0B3_', 4 * state,
                        [row(3, opening, opening + 1, 4 * state), row(4, 13, 20, 4 * state),
                         row(5, 9, 10, 4 * state)]))
                opening = source[2 + shift].index('{') + 1
                members.append(owner('_RNC' + root[2:] + ordinal + '0B3_', 3 * state,
                    [row(3 + shift, opening, opening + 1, 3 * state),
                     row(4 + shift, 13, 16, 3 * state),
                     row(4 + shift, source[3 + shift].index('row.values') + 1, len(source[3 + shift]) + 1, 3 * state),
                     row(5 + shift, 18, 21, 3 * state),
                     row(9 + shift, 18, 25, 3 * state), row(10 + shift, 13, 15, 3 * state),
                     row(11 + shift, 9, 10, 3 * state)]))
                raw = []
                for number in (6 + shift, 7 + shift):
                    text = source[number - 1]
                    if number==6+shift:
                        raw.append(row(number, text.index('value.') + 1, len(text), 2 * state))
                    else:
                        raw.extend([row(number,text.index('value.')+1,text.index('.clone')+1,2*state),
                                    row(number,text.index('clone')+1,text.index('clone')+6,2*state)])
                raw.append(row(8 + shift, 17, 18, 2 * state))
                members.append(owner('_RNCNC' + root[2:] + ordinal + '00B5_', 2 * state, raw))
            documents.append(members)
        children = [owner for owner in documents[1] if owner['name'].startswith('_RNCNC')]
        hot, cold = children
        if fault == 'foreign-prefix':
            foreign=copy.deepcopy(documents[1][0]);foreign['name']='foreign'
            foreign['regions']=[foreign['regions'][1]];documents[1].append(foreign)
        elif fault == 'cold-prefix':
            documents[1][0]['regions'][1][4]=0
        elif fault == 'missing-cold-prefix':
            next(o for o in documents[1] if o['name']=='_RNvCs2_7example9inventory')['regions'].pop(1)
        elif fault == 'wide-prefix':
            documents[1][0]['regions'][1][3]+=1
        elif fault == 'missing-cold':
            documents[1].remove(cold)
        elif fault == 'lost-hot':
            hot['count'] = 0
            for region in hot['regions']: region[4] = 0
        elif fault == 'hidden-cold':
            hot['regions'][1][4] = 0
        elif fault == 'entry-count':
            hot['count'] += 1
        elif fault == 'truncated-method':
            hot['regions'][2][3] -= 1
        elif fault == 'partial-call':
            hot['regions'][2][3] += 1
        elif fault == 'dropped-receiver':
            hot['regions'].pop(1)
        elif fault == 'foreign-copy':
            hot['name'] = hot['name'].replace('Cs1_', 'Cs9_')
        elif fault == 'extra-owner':
            foreign = copy.deepcopy(hot); foreign['name'] = 'foreign'; documents[1].append(foreign)
        elif fault == 'missing-field':
            hot['regions'].pop(1)
        elif fault == 'prefix-paint':
            hot['regions'].insert(0, [8, 30, 8, 35, hot['count'], 0, 0, 0])
        elif fault == 'channel':
            hot['regions'][0][7] = 1
        elif fault == 'changed-type':
            sources[1][7] = sources[1][7].replace('Child', 'Other')
        elif fault == 'changed-field':
            sources[1][9] = sources[1][9].replace('value.kind', 'value.name')
        counts = []
        for members in documents:
            work = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [region for owner in members for region in owner['regions']], work), work)))
        if fault == 'missing-da':
            counts[1] = [(line, quantity) for line, quantity in counts[1] if line != 9]
        def owners(base, head):
            for document, members in zip((base, head), documents):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0].update(expansions=[], branches=[], mcdc_records=[])
        return self.compare(before=counts[0], after=counts[1], mutate=owners, sources=(
            {'example.rs': ('\n'.join(sources[0]) + '\n').encode()},
            {'example.rs': ('\n'.join(sources[1]) + '\n').encode()}))

    def test_named_record_child_keeps_complete_cold_and_hot_field_geometry(self):
        receipt = self.named_record_child_callback_fixture()
        proof, = [row for row in receipt['retained_replacement_obligations']
                  if row['kind'] == 'closed-retained-callback-island']
        self.assertEqual([len(names) for names in proof['forest_names'][0]], [2, 2])
        self.assertEqual(receipt['deleted_mapped'], 0)
        self.assertIn([6, 9], proof['pairs'])
        self.assertIn([8, 11], proof['pairs'])

    def test_named_record_child_refuses_changed_counts_copies_source_or_fields(self):
        for fault in ('missing-cold', 'lost-hot', 'hidden-cold', 'entry-count', 'foreign-copy',
                      'extra-owner', 'missing-field', 'prefix-paint', 'channel', 'changed-type',
                      'changed-field', 'missing-da', 'truncated-method', 'partial-call', 'dropped-receiver',
                      'foreign-prefix', 'cold-prefix', 'missing-cold-prefix', 'wide-prefix'):
            with self.subTest(fault=fault):
                try: receipt = self.named_record_child_callback_fixture(fault)
                except ValueError: continue
                self.assertFalse(any(row['kind'] == 'closed-retained-callback-island'
                    for row in receipt.get('retained_replacement_obligations', [])))

    def sbom_advisory_property_array_compare(self, fault=None):
        file = 'src/core/security/sbom_shared.rs'
        entries = [
            'SbomProperty {',
            '    name: "omg:advisory:title".into(),',
            '    value: finding.summary.clone(),',
            '},',
            'SbomProperty {',
            '    name: "omg:advisory:nevra".into(),',
            '    value: native.advisory_nevra.clone(),',
            '},',
            'SbomProperty {',
            '    name: "omg:advisory:published-severity".into(),',
            '    value: native.published_severity.clone(),',
            '},',
        ]
        beginning = ['fn compose(audit: &Audit) {',
                     '    for (name, findings) in &audit.vulnerabilities {',
                     '        for finding in findings {']
        lookup = [
            '            let reference = identities.get(&key).ok_or_else(|| {',
            '                anyhow::anyhow!("missing fixture component")',
            '            })?;',
        ]
        advisories = [
            '                advisories: finding.native_advisory.as_ref().map(|native| {',
            '                    describe(native);',
            '                }),',
        ]
        sources = [
            [*beginning, *lookup, '            vulnerabilities.push(SbomVulnerability {',
             '                properties: finding.native_advisory.as_ref().map(|native| {',
             '                    vec![', *['                        ' + line for line in entries],
             '                    ]',
             '                    .into_iter().filter(|property| !property.value.is_empty()).collect()',
             '                }).unwrap_or_default(),', *advisories, '            });', '        }', '    }', '}'],
            [*beginning, *lookup, '            if let Some(native) = &finding.native_advisory {',
             '                properties.extend(', '                    [',
             *['                    ' + line for line in entries],
             '                    ]',
             '                    .into_iter().filter(|property| !property.value.is_empty()),',
             '                );', '            }',
             '            vulnerabilities.push(SbomVulnerability {',
             '                properties,', *advisories, '            });',
             '        }', '    }', '}'],
        ]
        docs = []
        counts = []
        for side, lines in enumerate(sources):
            array = lines.index('                    [' if side else '                    vec![') + 1
            lookup_line = lines.index(lookup[0]) + 1
            copies = []
            for copy_number in (0, 1):
                state = int(copy_number == 1)
                if side and fault == 'redistributed-count':
                    state = 1 - state
                symbol = f'_RNvNtNtNtCs{1 + copy_number}_7omg_lib4core8security11sbom_shared7compose'
                def span(number, value, quantity):
                    column = lines[number - 1].index(value) + 1
                    return [number, column, number, column + len(value), quantity, 0, 0, 0]
                root = dict(name=symbol, count=1, filenames=['/src/' + file],
                            regions=[span(1, 'fn compose(audit: &Audit)', 1), span(len(lines), '}', 1)])
                root['regions'].extend([
                    span(lookup_line, 'reference', state),
                    span(lookup_line, 'identities', state),
                    span(lookup_line, 'ok_or_else', state),
                    span(lookup_line+2, '?', state),
                ])
                if side and fault == 'missing-lookup-continuation' and copy_number == 0:
                    root['regions'].pop()
                copies.append(dict(name='_RNC'+symbol[2:]+'s2_0B9_', count=state,
                    filenames=['/src/' + file], regions=[span(lookup_line, '{',state),
                    span(lookup_line+1,'anyhow::anyhow!',state), span(lookup_line+2,'}',state)]))
                raw = [[array, 21, array+13, 22, state, 0, 0, 0]] if side else [span(array, 'vec!', state)]
                for record in (array+1, array+5, array+9):
                    first = lines[record - 1].index('SbomProperty') + 1
                    if not side or record != array+9:
                        raw.append([record, first, record + 3, first + 1, state, 0, 0, 0])
                    literal = entries[record - array].split('"')[1]
                    raw.extend([span(record + 1, '"' + literal + '"', state),
                                span(record + 1, 'into', state)])
                if side:
                    if fault == 'foreign-record-owner' and copy_number == 0:
                        copies.append(dict(name='foreign',count=1,filenames=['/src/' + file],regions=[raw.pop()]))
                    root['regions'].extend(raw)
                else:
                    copies.append(dict(name='_RNC'+symbol[2:]+'s1_0B9_', count=state,
                                       filenames=['/src/' + file], regions=raw))
                callback = lines.index(advisories[0]) + 1
                copies.append(dict(name='_RNC'+symbol[2:]+'0B9_', count=1,
                    filenames=['/src/' + file], regions=[span(callback,'{',1),
                    span(callback+1,'describe',1),span(callback+2,'}',1)]))
                copies.append(root)
            if side and fault == 'source-value':
                lines[array+2] = lines[array+2].replace('finding.summary', 'finding.id')
            work = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for owner in copies for row in owner['regions']], work), work)))
            docs.append(copies)
        def owners(base, head):
            for document, members in zip((base, head), docs):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0]['expansions'] = []
        return self.compare(before=counts[0], after=counts[1], mutate=owners, filename=file,
            sources=tuple({file: ('\n'.join(lines) + '\n').encode()} for lines in sources))

    def test_sbom_advisory_properties_keep_all_observed_initializer_copies(self):
        result = self.sbom_advisory_property_array_compare()
        proof, = [row for row in result['retained_replacement_obligations']
                  if row.get('kind') == 'retained-sbom-advisory-properties']
        self.assertIn([15, 15], proof['pairs'])
        self.assertEqual(result['deleted_mapped'], 0)
        for fault in ('redistributed-count', 'foreign-record-owner', 'source-value'):
            with self.subTest(fault=fault):
                try:
                    rejected = self.sbom_advisory_property_array_compare(fault)
                except ValueError:
                    continue
                self.assertFalse(any(row.get('kind') == 'retained-sbom-advisory-properties'
                                     for row in rejected['retained_replacement_obligations']))

    def test_sbom_identity_lookup_retains_the_call_and_error_propagation(self):
        def lookup_pairs(result):
            return [row['pairs'] for row in result.get('retained_replacement_obligations', [])
                    if row.get('kind') == 'closed-retained-callback-island' and [4,4] in row['pairs']]
        result = self.sbom_advisory_property_array_compare()
        self.assertEqual(lookup_pairs(result), [[[4,4],[5,5],[6,6]]])
        try:
            missing = self.sbom_advisory_property_array_compare('missing-lookup-continuation')
        except ValueError:
            return
        self.assertFalse(lookup_pairs(missing))

    def test_block_mapper_preserves_complete_cold_descendant_and_context(self):
        receipt=self.closed_retained_callback_island_fixture()
        proof,=[r for r in receipt['retained_replacement_obligations'] if r['kind']=='closed-retained-callback-island']
        self.assertEqual(proof['pairs'],[[3,6],[4,7],[5,8],[6,9],[7,10]])
        self.assertEqual(receipt['deleted_mapped'],0)
        self.assertEqual(len(proof['forest_names'][0]),2)
        self.assertEqual([len(names) for names in proof['forest_names'][0]],[3,3])

    def test_record_expression_mapper_preserves_complete_cold_context(self):
        receipt=self.closed_retained_callback_island_fixture(record=True)
        proof,=[r for r in receipt['retained_replacement_obligations'] if r['kind']=='closed-retained-callback-island']
        self.assertEqual(proof['pairs'],[[4,7],[5,8]])
        self.assertEqual(receipt['deleted_mapped'],0)

    def test_callback_island_refuses_missing_foreign_and_changed_authority(self):
        for fault in ('missing-cold-descendant','foreign-descendant','lost-hot-mapper','lost-region','extra-touching-owner',
                      'changed-body','changed-receiver','changed-signature','changed-lexical-role','wrong-nested-ordinal','missing-da'):
            with self.subTest(fault=fault):
                try:receipt=self.closed_retained_callback_island_fixture(fault=fault)
                except ValueError:continue
                self.assertFalse(any(r['kind']=='closed-retained-callback-island' for r in receipt.get('retained_replacement_obligations',[])))

    def test_callback_island_requires_real_added_filter_owner(self):
        for fault in ('missing-filter','cold-filter'):
            with self.subTest(fault=fault):
                with self.assertRaises(ValueError):self.closed_retained_callback_island_fixture(fault=fault)

    def test_callback_import_change_requires_an_unused_exact_non_trait_enum(self):
        old=((),(('use','super','::','scan','::','{','Severity',',','Result','}',';'),))
        new=((),(('use','super','::','scan','::','{','Severity',',','Coverage',',','Result','}',';'),))
        blobs=({}, {'src/core/security/scan.rs':b'pub enum Coverage { Assessed, Unknown }'})
        check=coverage.callback_island_import_context
        self.assertTrue(check('src/core/security/sbom_shared.rs',(old,new),('license','clone'),blobs,[100000]))
        for source in (b'pub trait Coverage { fn clone(&self); }',b'pub type Coverage = Other;',
                       b'pub enum Other { Unknown }',b'pub enum Coverage { Unknown } fn Coverage() {}'):
            with self.subTest(source=source):
                self.assertFalse(check('src/core/security/sbom_shared.rs',(old,new),('clone',),
                    ({},{'src/core/security/scan.rs':source}),[100000]))
        self.assertFalse(check('src/core/security/sbom_shared.rs',(old,new),('Coverage',),blobs,[100000]))
        self.assertFalse(check('src/core/security/sbom_shared.rs',(old,new),('clone',),None,[100000]))

    def same_qualified_positive_routine_fixture(self,kind='sync',fault=None):
     old=['#[cfg(test)]','mod tests {','    #[tokio::test]','    async fn routine() {',
          '        let error = action_old()','            .await','            .expect_err("must refuse unavailable evidence");',
          '        assert_eq!(','            error.old_kind(),','            "unavailable"','        );','    }','}']
     if kind=='sync':
      new=[*old[:2],'    #[test]','    fn routine() {','        let error = action_new();',
           '        assert_eq!(','            error.new_kind(),','            "unavailable"','        );','    }','}']
     else:
      new=[*old[:5],old[5],old[6],'        let typed = error.downcast::<E>().expect("typed error");',*old[7:]]
      new[4]=new[4].replace('action_old','action_new');new[9]=new[9].replace('old_kind','new_kind')
     sources=[old,new];documents=[]
     for side,source in enumerate(sources):
      parent=f'_RNvNtCs{side+1}_7example5tests7routine';async_body=side==0 or kind=='async'
      first,last=4,len(source)-1;assert_line=next(i for i,t in enumerate(source,1) if 'assert_eq!' in t)
      def row(a,b,c,d,count=1):return [a,b,c,d,count,0,0,0]
      def owner(name,regions):return dict(name=name,count=1,filenames=['/src/example.rs'],regions=regions,branches=[],mcdc_records=[])
      entry=row(first,source[first-1].index('fn')+1,first,source[first-1].index('{'))
      closing=row(last,5,last,6)
      active=[row(5,13,5,len(source[4])+1)]
      if async_body:active.extend([row(6,14,6,19),row(7,14,7,len(source[6])+1)])
      if side and kind=='async':active.append(row(8,13,8,len(source[7])+1))
      active.extend([row(assert_line,9,assert_line,19),row(assert_line+1,13,assert_line+1,len(source[assert_line])+1)])
      if async_body:
       body_col=source[3].index('{')+1
       documents.append([owner(parent,[entry,row(assert_line,9,assert_line+3,11),closing]),
         owner('_RNC'+parent[2:]+'0B5_',[row(first,body_col,first,body_col+1),*active])])
      else:documents.append([owner(parent,[entry,row(assert_line,9,assert_line+3,11),*active,closing])])
     if fault=='hidden-cold-region':documents[1][-1]['regions'][-2][4]=0
     elif fault=='cold-entry':documents[1][-1]['count']=0
     elif fault=='foreign-touching-owner':
      o=copy.deepcopy(documents[1][-1]);o['name']='foreign';o['count']=0
      for r in o['regions']:r[4]=0
      documents[1].append(o)
     elif fault=='missing-body' and kind=='async':documents[1].pop()
     elif fault=='different-declaration':
      new[3]=new[3].replace('routine','another');
      for o in documents[1]:o['name']=o['name'].replace('7routine','7another')
     elif fault=='different-module':
      for o in documents[1]:o['name']=o['name'].replace('5tests','5other')
     elif fault=='different-disambiguator':
      for o in documents[1]:o['name']=o['name'].replace('7routine','s_7routine')
     elif fault=='missing-copy':
      for o in copy.deepcopy(documents[0]):o['name']=o['name'].replace('Cs1_','Cs3_');documents[0].append(o)
     elif fault=='raw-channel-flag':documents[1][-1]['regions'][0][5]=1
     elif fault=='branch-channel':documents[1][-1]['branches']=[[4,1,4,2,1,0,0,0,0]]
     elif fault=='unknown-test-attribute':new[2]='    #[other::test]'
     elif fault=='result-type':new[3]=new[3].replace('() {','() -> Result<()> {')
     elif fault=='missing-test-gate':new[0]='#[cfg(feature = "other")]'
     counts=[]
     for owners in documents:
      work=coverage._ObserverWork();counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments([r for o in owners for r in o['regions']],work),work)))
     def owners(base,head):
      for document,members in zip((base,head),documents):
       document['data'][0]['functions']=members
       document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
     return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=(
      {'example.rs':('\n'.join(old)+'\n').encode()},{'example.rs':('\n'.join(new)+'\n').encode()}))

    def test_existing_positive_sync_rewrite_keeps_zero_deletion_credit(self):
     result=self.same_qualified_positive_routine_fixture()
     self.assertEqual(result['deleted_mapped'],0)
     self.assertEqual(result['deleted_summary_found'],0)

    def test_same_qualified_async_routine_retains_await_and_refusal(self):
     result=self.same_qualified_positive_routine_fixture('async')
     proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='same-qualified-positive-test']
     self.assertEqual([len(side[0]) for side in proof['phase_forests']],[2,2])
     self.assertIn([6,6],proof['pairs']);self.assertIn([7,7],proof['pairs'])

    def test_same_qualified_positive_routine_rejects_cold_foreign_or_missing_evidence(self):
     for fault in ('hidden-cold-region','cold-entry','foreign-touching-owner','missing-body','different-declaration',
                   'different-module','different-disambiguator','missing-copy','raw-channel-flag','branch-channel',
                   'unknown-test-attribute','result-type','missing-test-gate'):
      with self.subTest(fault=fault):
       try:result=self.same_qualified_positive_routine_fixture('async',fault)
       except ValueError:continue
       self.assertFalse(any(r.get('kind')=='same-qualified-positive-test' for r in result.get('retained_replacement_obligations',[])))

    def local_impl_fixture(self,fault=None):
     old=['#[cfg(test)]','mod tests {','    #[tokio::test]','    async fn routine() {','        struct Local;',
          '        impl Source for Local {','            fn old_call(&self) -> Pin<Box<dyn Future<Output = ()>>> {',
          '                Box::pin(async move {','                    checked_old();','                })','            }','        }',
          '        route_old().await;','    }','}']
     new=[line.replace('old_call','new_call').replace('checked_old','checked_new').replace('route_old','route_new') for line in old]
     sources=[old,new];documents=[]
     for side,source in enumerate(sources):
      root=f'_RNvNtCs{side+1}_7example5tests7routine'
      local=f'_RNvXNCNvNtCs{side+1}_7example5tests7routine0NtB2_5LocalNtB8_6Source8'+('old_call' if side==0 else 'new_call')
      nested=f'_RNCNvXNCNvNtCs{side+1}_7example5tests7routine0NtB4_5LocalNtBa_6Source8'+('old_call' if side==0 else 'new_call')+'0Ba_'
      def row(line,start,end,count=1):return [line,start,line,end,count,0,0,0]
      def owner(name,regions):return dict(name=name,count=1,filenames=['/src/example.rs'],regions=regions,branches=[],mcdc_records=[])
      outer_col=source[3].index('{')+1;inner_col=source[7].index('{')+1
      members=[owner(root,[row(4,11,source[3].index('{')),row(13,9,len(source[12])+1),row(14,5,6)]),
          owner('_RNC'+root[2:]+'0B5_',[row(4,outer_col,outer_col+1),row(13,9,len(source[12])+1)]),
          owner(local,[row(7,13,source[6].index('{')),row(8,17,25),row(11,13,14)]),
          owner(nested,[row(8,inner_col,inner_col+1),row(9,21,len(source[8])+1),row(10,17,18)])]
      documents.append(members)
     if fault=='cold-local-region':documents[1][3]['regions'][1][4]=0
     elif fault=='cold-local-entry':documents[1][2]['count']=0
     elif fault=='foreign-local-namespace':
      for member in documents[1][2:]:member['name']=member['name'].replace('7routine','7another')
     elif fault=='wrong-trait':
      for member in documents[1][2:]:member['name']=member['name'].replace('6Source','6Differ')
     elif fault=='wrong-self-type':
      for member in documents[1][2:]:member['name']=member['name'].replace('5Local','5Other')
     elif fault=='missing-local-body':documents[1].pop()
     elif fault=='extra-local-body':documents[1].append(copy.deepcopy(documents[1][3]))
     elif fault=='wrong-body-counter':documents[1][3]['regions'][0][4]=2
     elif fault=='wrong-closing-counter':documents[1][2]['regions'][-1][4]=2
     elif fault=='raw-flag':documents[1][3]['regions'][0][5]=1
     counts=[]
     for members in documents:
      work=coverage._ObserverWork();counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments([r for o in members for r in o['regions']],work),work)))
     def owners(base,head):
      for document,members in zip((base,head),documents):
       document['data'][0]['functions']=members;document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
     return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=(
       {'example.rs':('\n'.join(old)+'\n').encode()},{'example.rs':('\n'.join(new)+'\n').encode()}))

    def test_positive_local_impl_forest_keeps_source_bound_constructor_and_body(self):
     result=self.local_impl_fixture()
     proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='same-qualified-positive-test']
     self.assertEqual([len(side[0]) for side in proof['phase_forests']],[4,4])
     self.assertEqual(proof['mapped_credit'],[0,0]);self.assertEqual(proof['summary_credit'],[0,0])
     self.assertEqual(proof['local_impl_roles'][0],proof['local_impl_roles'][1])

    def test_local_impl_forest_refuses_cold_foreign_or_incomplete_members(self):
     for fault in ('cold-local-region','cold-local-entry','foreign-local-namespace','wrong-trait','wrong-self-type',
                   'missing-local-body','extra-local-body','wrong-body-counter','wrong-closing-counter','raw-flag'):
      with self.subTest(fault=fault):
       try:r=self.local_impl_fixture(fault)
       except ValueError:continue
       self.assertFalse(any(p.get('kind')=='same-qualified-positive-test' and any(p.get('local_impl_roles',())) for p in r.get('retained_replacement_obligations',[])))

    def test_local_scope_decoder_is_opt_in_and_requires_complete_backreferences(self):
     symbol='_RNvXNCNvNtCs1_7example5tests7routine0NtB2_5LocalNtB8_6Source8old_call'
     self.assertIsNone(coverage.nominal_method_path(symbol))
     shape=coverage.nominal_method_path(symbol,local_scope=True)
     self.assertEqual(shape.self_type[-1],('Local',''))
     self.assertEqual(shape.method,('old_call',''))
     for bad in (symbol.replace('B2_','B9_'),symbol.replace('routine0','routine1'),symbol+'extra'):
      self.assertIsNone(coverage.nominal_method_path(bad,local_scope=True))

    def projected_input_fixture(self,fault=None):
     old=['fn channel_sdks(channel: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {', '    channel', '        .get("releases")', '        .and_then(serde_json::Value::as_array)', '        .into_iter()', '        .flatten()', '        .flat_map(|release| {', '            release.get("sdk").into_iter().chain(', '                release', '                    .get("sdks")', '                    .and_then(serde_json::Value::as_array)', '                    .into_iter()', '                    .flatten(),', '            )', '        })', '}', '', '/// Collect every SDK feature band from one channel document.', 'fn parse_channel_sdks(channel: &serde_json::Value, prerelease: bool) -> Vec<DotnetVersion> {', '    let mut versions: Vec<_> = channel_sdks(channel)', '        .filter_map(|sdk| {', '            sdk.get("version")', '                .and_then(serde_json::Value::as_str)', '                .filter(|version| !version.is_empty())', '                .map(|version| DotnetVersion {', '                    version: version.to_owned(),', '                    prerelease,', '                })', '        })', '        .collect();', '    versions.sort_by(|a, b| super::common::version_cmp(&b.version, &a.version));', '    versions.dedup_by(|a, b| a.version == b.version);', '    versions', '}']
     new=['fn channel_sdks(channel: &serde_json::Value) -> impl Iterator<Item = (&serde_json::Value, &serde_json::Value)> {', '    channel', '        .get("releases")', '        .and_then(serde_json::Value::as_array)', '        .into_iter()', '        .flatten()', '        .flat_map(|release| {', '            release.get("sdk").into_iter().chain(', '                release', '                    .get("sdks")', '                    .and_then(serde_json::Value::as_array)', '                    .into_iter()', '                    .flatten(),', '            )', '                .map(move |sdk| (release, sdk))', '        })', '}', '', '/// Collect every SDK feature band from one channel document.', 'fn parse_channel_sdks(channel: &serde_json::Value, prerelease: bool) -> Vec<DotnetVersion> {', '    let mut versions: Vec<_> = channel_sdks(channel)', '        .filter_map(|(_, sdk)| {', '            sdk.get("version")', '                .and_then(serde_json::Value::as_str)', '                .filter(|version| !version.is_empty())', '                .map(|version| DotnetVersion {', '                    version: version.to_owned(),', '                    prerelease,', '                })', '        })', '        .collect();', '    versions.sort_by(|a, b| super::common::version_cmp(&b.version, &a.version));', '    versions.dedup_by(|a, b| a.version == b.version);', '    versions', '}']
     if fault=='standard-unused-import':new=['use std::collections::BTreeMap;']+new
     if fault=='impure-first-field':new=[s.replace('(release, sdk)','(inspect(release), sdk)') for s in new]
     if fault=='unknown-producer-receiver':
      old=[s.replace('release.get("sdk")','release.custom("sdk")') for s in old];new=[s.replace('release.get("sdk")','release.custom("sdk")') for s in new]
     if fault=='wrong-projected-value':new=[s.replace('(release, sdk)','(sdk, release)') for s in new]
     elif fault=='changed-producer':new=[s.replace('.get("sdks")','.get("other")') for s in new]
     elif fault=='changed-caller':new=[s.replace('sdk.get("version")','sdk.get("other")') for s in new]
     elif fault=='trait-import':new=['use extension::MapTrait;']+new
     sources=[old,new];documents=[]
     for side,source in enumerate(sources):
      first=next(i for i,s in enumerate(source,1) if s.startswith('fn parse_channel_sdks'))
      last=len(source);cb=next(i for i,s in enumerate(source,1) if '.filter_map(' in s)
      cbend=next(i for i in range(cb+1,last+1) if source[i-1]=='        })')
      filterline=next(i for i in range(first,last+1) if '.filter(|version|' in source[i-1]);record=filterline+1
      sort=next(i for i in range(first,last+1) if 'versions.sort_by' in source[i-1]);dedup=sort+1
      members=[]
      for number,state in enumerate((0,1),1):
       root=f'_RNvCs{side*2+number}_7example18parse_channel_sdks'
       def row(line,start,end,count=state):return [line,start,line,end,count,0,0,0]
       def owner(name,rows):return dict(name=name,count=state,filenames=['/src/example.rs'],regions=rows,branches=[],mcdc_records=[])
       brace=source[cb-1].index('{')+1
       members += [owner(root,[row(first,1,source[first-1].index('{')),row(first+1,9,len(source[first])+1),row(cbend+1,9,len(source[cbend])+1),row(last,1,2)]),
         owner('_RNC'+root[2:]+'0B3_',[row(cb,brace,brace+1),row(cb+1,13,len(source[cb])+1),row(cbend,9,10)]),
         owner('_RNCNC'+root[2:]+'00B5_',[row(filterline,source[filterline-1].index('!')+1,len(source[filterline-1])-1)]),
         owner('_RNCNC'+root[2:]+'0s_0B5_',[row(record,source[record-1].index('DotnetVersion')+1,len(source[record-1])+1),row(record+1,21,len(source[record])+1),row(record+2,21,len(source[record+1])+1)]),
         owner('_RNC'+root[2:]+'s_0B3_',[row(sort,29,len(source[sort-1]))]),
         owner('_RNC'+root[2:]+'s0_0B3_',[row(dedup,30,len(source[dedup-1]))])]
      documents.append(members)
     if fault=='lost-hot-region':documents[1][-5]['regions'][1][4]=0
     elif fault=='missing-cold-copy':documents[1]=documents[1][6:]
     elif fault=='extra-cold-copy':
      for o in copy.deepcopy(documents[1][:6]):o['name']=o['name'].replace('Cs3_','Cs9_');documents[1].append(o)
     elif fault=='foreign-callback':documents[1][1]['name']=documents[1][1]['name'].replace('18parse_channel_sdks','18parse_channel_sdkz')
     elif fault=='wrong-ordinal':documents[1][2]['name']=documents[1][2]['name'].replace('00B5_','0s0_0B5_')
     elif fault=='raw-channel':documents[1][1]['regions'][0][5]=1
     elif fault=='wrong-header-coordinate':documents[1][1]['regions'][0][1]-=1
     counts=[]
     for members in documents:
      work=coverage._ObserverWork();counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments([r for o in members for r in o['regions']],work),work)))
     def owners(base,head):
      for document,members in zip((base,head),documents):document['data'][0]['functions']=members;document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
     return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=tuple({'example.rs':('\n'.join(s)+'\n').encode()} for s in sources))

    def test_projected_input_preserves_complete_hot_and_cold_forests(self):
     result=self.projected_input_fixture();proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='projected-iterator-input']
     self.assertEqual([len(s) for s in proof['forest_names']],[12,12]);self.assertEqual(proof['summary_credit'],[0,0]);self.assertEqual(proof['mapped_credit'],[0,0])

    def test_projected_input_allows_only_unused_standard_collection_import(self):
     result=self.projected_input_fixture('standard-unused-import')
     self.assertTrue(any(r.get('kind')=='projected-iterator-input' for r in result.get('retained_replacement_obligations',[])))

    def test_projected_input_refuses_changed_values_context_or_incomplete_forests(self):
     for fault in ('impure-first-field','unknown-producer-receiver','wrong-projected-value','changed-producer','changed-caller','trait-import','lost-hot-region','missing-cold-copy','extra-cold-copy','foreign-callback','wrong-ordinal','raw-channel','wrong-header-coordinate'):
      with self.subTest(fault=fault):
       try:result=self.projected_input_fixture(fault)
       except ValueError:continue
       self.assertFalse(any(r.get('kind')=='projected-iterator-input' for r in result.get('retained_replacement_obligations',[])))

    def closed_sync_fixture(self,callbacks=True,fault=None,factory=False,array=False):
     old=['#[cfg(test)]','mod tests {','    #[test]','    fn routine() {',
          '        let finding = Row {','            id: "fixture",','        };']
     if callbacks:old+=['        let values = items().map(|item| item.name()).collect::<Vec<_>>();',
                       '        assert!(items().any(|item| item.name() == "fixture"));']
     old+=['        assert!(finding.id == "fixture");','    }','}']
     if factory:
      old[4]='        let finding = |id: &str| Row {'
      old[6:6]=['            name: id.into(),']
      old[-3]='        assert!(finding("sample").id == "fixture");'
     if array:
      old[4]='        let finding = [Row {'
      old[6]='        }];'
      old[-3]='        assert!(finding[0].id == "fixture");'
     new=old[:5]+['            status: Status::Applicable,']+old[5:]
     if callbacks:
      old=[line.replace('Row {','serde_json::json!({').replace('id: "fixture",','"id": "fixture"').replace('        };','        });') for line in old]
      new=old[:5]+['            "status": "applicable",']+old[5:]
     if callbacks:new=[line.replace('.any(|item|','.find(|(_, item)|') for line in new]
     if fault=='changed-json-value':new=[line.replace('"id": "fixture"','"id": "other"') for line in new]
     elif fault=='live-json-value':new=[line.replace('"status": "applicable"','"status": side_effect()') for line in new]
     elif fault=='impure-record-field':new=[line.replace('Status::Applicable','Status::from_code()') for line in new]
     elif fault=='changed-old-assert':new=[line.replace('finding.id == "fixture"','finding.id == "other"') for line in new]
     if fault=='foreign-context':new=[line.replace('mod tests','mod other') for line in new]
     elif fault=='missing-test-gate':new[0]='#[cfg(feature = "other")]'
     elif fault=='unknown-callback':new=[line.replace('.find(','.inspect(') for line in new]
     elif fault=='block-callback':new=[line.replace('| item.name() == "fixture"','| { item.name() == "fixture" }') for line in new]
     elif fault=='factory-parameter':new[4]=new[4].replace('&str','&Path')
     sources=[old,new];documents=[]
     for side,source in enumerate(sources):
      root=f'_RNvNtCs{side+1}_7example5tests7routine'
      def row(line,start,end,count=1):return [line,start,line,end,count,0,0,0]
      def owner(name,quantity,regions):return dict(name=name,count=quantity,filenames=['/src/example.rs'],regions=regions,branches=[],mcdc_records=[])
      last=len(source)-1
      members=[owner(root,1,[row(4,5,source[3].index('{')),row(5,9,len(source[4])+1),row(last-1,9,len(source[last-2])+1),row(last,5,6)])]
      if callbacks:
       for number,method in enumerate(('map','any' if side==0 else 'find')):
        line=[n for n,text in enumerate(source,1) if 'item.name()' in text][number]
        first=source[line-1].index('item.name()')+1;lastcol=first+len('item.name()' if number==0 else 'item.name() == "fixture"')
        ordinal=('0','s_0')[number if side==0 else 1-number]
        quantity=number+2
        members.append(owner('_RNC'+root[2:]+ordinal+'B5_',quantity,[row(line,first,first+len('item.name'),quantity),row(line,first+len('item.name()'),lastcol,quantity)] if number else [row(line,first,first+len('item'),quantity),row(line,first+len('item.'),lastcol-2,quantity)]))
      if factory:
       record=[row(n,source[n-1].index(': ')+3,len(source[n-1]),3) for n in range(6,8+side)]
       record.append(row(8+side,9,10,3))
       members.append(owner('_RNC'+root[2:]+'0B5_',3,record))
      if array:
       members[0]['regions'].extend(row(n,source[n-1].index(': ')+3,len(source[n-1])) for n in range(6,7+side))
      documents.append(members)
     if fault=='cold-root':documents[1][0]['count']=0;documents[1][0]['regions'][0][4]=0
     elif fault=='cold-child':documents[1][1]['count']=0;documents[1][1]['regions'][0][4]=0
     elif fault=='hidden-child-region':documents[1][1]['regions'][-1][4]=0
     elif fault=='missing-child':documents[1].pop()
     elif fault=='foreign-child':documents[1][1]['name']=documents[1][1]['name'].replace('7routine','7another')
     elif fault=='wrong-child-slot':documents[1][1]['regions'][0][1]-=1
     elif fault=='raw-channel':documents[1][1]['regions'][0][5]=1
     elif fault=='foreign-source':documents[1][1]['filenames']=['/src/other.rs']
     elif fault=='extra-cold-copy':
      for member in copy.deepcopy(documents[1]):
       member['name']=member['name'].replace('Cs2_','Cs9_');member['count']=0
       for r in member['regions']:r[4]=0
       documents[1].append(member)
     counts=[]
     for members in documents:
      work=coverage._ObserverWork();counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments([r for o in members for r in o['regions']],work),work)))
     def owners(base,head):
      for document,members in zip((base,head),documents):document['data'][0]['functions']=members;document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
     return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=tuple({'example.rs':('\n'.join(s)+'\n').encode()} for s in sources))

    def test_closed_sync_test_forest_preserves_root_and_expression_callback_ownership(self):
     for callbacks in (False,True):
      with self.subTest(callbacks=callbacks):
       result=self.closed_sync_fixture(callbacks)
       proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='same-qualified-positive-test']
       self.assertEqual([len(s[0]) for s in proof['phase_forests']],[3,3] if callbacks else [1,1])
       self.assertEqual(proof['mapped_credit'],[0,0]);self.assertEqual(proof['summary_credit'],[0,0])

    def test_closed_sync_fixture_growth_preserves_prior_values_and_rejects_live_inputs(self):
     for callbacks,fault in ((True,'changed-json-value'),(True,'live-json-value'),(False,'impure-record-field'),(False,'changed-old-assert')):
      with self.subTest(fault=fault):
       try:result=self.closed_sync_fixture(callbacks,fault)
       except ValueError:continue
       self.assertFalse(any(r.get('kind')=='same-qualified-positive-test' for r in result.get('retained_replacement_obligations',[])))

    def test_closed_sync_cohort_refuses_cold_foreign_or_unsupported_members(self):
     for fault in ('cold-root','cold-child','hidden-child-region','missing-child','foreign-child','wrong-child-slot','raw-channel','foreign-source','extra-cold-copy','foreign-context','missing-test-gate','unknown-callback','block-callback'):
      with self.subTest(fault=fault):
       try:result=self.closed_sync_fixture(True,fault)
       except ValueError:continue
       self.assertFalse(any(r.get('kind')=='same-qualified-positive-test' for r in result.get('retained_replacement_obligations',[])))

    def test_closed_sync_record_factory_retains_its_compiled_child(self):
     result=self.closed_sync_fixture(False,factory=True)
     proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='same-qualified-positive-test']
     self.assertEqual([len(s[0]) for s in proof['phase_forests']],[2,2])
     self.assertEqual(proof['mapped_credit'],[0,0])
     for fault in ('factory-parameter','impure-record-field','cold-child','hidden-child-region',
                   'missing-child','foreign-child','wrong-child-slot','raw-channel'):
      with self.subTest(fault=fault):
       try:result=self.closed_sync_fixture(False,fault,factory=True)
       except ValueError:continue
       self.assertFalse(any(r.get('kind')=='same-qualified-positive-test' for r in result.get('retained_replacement_obligations',[])))

    def test_closed_sync_record_retains_a_single_element_array_fixture(self):
     result=self.closed_sync_fixture(False,array=True)
     proof,=[r for r in result.get('retained_replacement_obligations',[]) if r.get('kind')=='same-qualified-positive-test']
     self.assertEqual([len(s[0]) for s in proof['phase_forests']],[1,1])
     self.assertEqual(proof['summary_credit'],[0,0])
