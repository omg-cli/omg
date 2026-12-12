"""Track unchanged inline callbacks and error contexts through local edits."""

import bisect
from collections import Counter
import difflib
import re

from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge, _llvm22_rows, _llvm22_segments,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, plain_rust_function_symbol,
    rust_same_crate_backref,
)
from omg_coverage_owners import source_owner_span


def retained_inline_callback_source(descriptor, inventory, source, work, *, direct_loop=False):
    """Bind a public free function ending in one single-argument block closure."""
    code=inventory[0];fn=descriptor['row'];first,last=descriptor['group'][:2]
    expected=['pub'] if direct_loop else ['#','[','inline',']','pub']
    if (descriptor['attributes']!=expected or descriptor['context'][0]
            or not direct_loop and (first<2 or source[first-2]!='#[inline]')):
        return None
    declaration=fn['first']+len(expected)-1; start=fn['opening']+1
    _construct_charge(work,fn['end']-start+1)
    if (fn['end']-start<8 or code.words[declaration:declaration+2]!=['pub','fn']
            or code.position(code.starts[declaration])[0]!=first
            or code.words[start+1:start+6]!=['(','|',code.words[start+3],'|','{']
            or re.fullmatch(r'[A-Za-z_]\w*',code.words[start],re.ASCII) is None
            or re.fullmatch(r'[A-Za-z_]\w*',code.words[start+3],re.ASCII) is None
            or code.pairs.get(start+1)!=fn['end']-1 or code.pairs.get(start+5)!=fn['end']-2):
        return None
    def span(a,b):
        return (*code.position(code.starts[a]),*code.position(code.ends[b]))
    opener=start+5;closer=code.pairs[opener]
    body=range(opener+1,closer)
    pipes=[i for i in body if code.words[i]=='|' or not direct_loop and code.words[i]=='||']
    inner=None
    if pipes:
        if len(pipes)!=2 or pipes[1]!=pipes[0]+2:
            return None
        token=pipes[0];parent=code.parents[token]
        argument=code.words[token+1]
        if parent is None or token!=parent+1:
            return None
        if direct_loop:
            nested=code.words[token+3:token+9]
            if (code.words[parent-2:parent+1]!=['.','is_some_and','(']
                    or code.pairs.get(parent)!=token+9 or len(nested)!=6
                    or nested[1:4]!=['(',argument,','] or nested[5]!=')'
                    or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None
                           for word in (argument,nested[0],nested[4]))):
                return None
            inner=tuple(span(token+i,token+i) for i in (3,5,7))
        else:
            nested=code.words[token+3:token+12]
            if (code.words[parent-2:parent+1]!=['.','map','(']
                    or code.pairs.get(parent)!=token+12 or len(nested)!=9
                    or nested[0]!=argument or nested[1:2]!=['.'] or nested[3:6]!=['(',')','.']
                    or nested[7:]!=['(',')'] or any(re.fullmatch(r'[A-Za-z_]\w*',word,re.ASCII) is None
                    for word in (argument,nested[2],nested[6]))):
                return None
            inner=tuple(span(token+i,token+i) for i in (3,5,9))
    return (span(declaration,fn['opening']-1),span(start,start),span(fn['end'],fn['end']),
            span(opener,opener),span(closer,closer),inner)


def retained_loop_insertion(inventories, sides, spans, operations, work):
    """Observe a complete direct loop header followed by one nested statement insertion."""
    changes=[op for op in operations if op[0]!='equal']
    if len(changes)!=1 or changes[0][0]!='insert':
        return None
    _,begin,_,new_begin,new_end=changes[0]
    if not begin or begin!=new_begin:
        return None
    slots=[]
    for inventory, side, bounds in zip(inventories,sides,spans):
        code=inventory[0];number=bounds[0]+begin-1
        token=bisect.bisect_left(code.starts,code.offsets[number-1])
        end=bisect.bisect_left(code.starts,code.offsets[number])
        words=code.words[token:end]
        _construct_charge(work,sum(len(word)+1 for word in words))
        parent=code.parents[token]
        if (len(words)!=9 or words[0]!='for' or words[2]!='in' or words[4]!='.'
                or words[6:]!=['(',')','{'] or parent is None or parent<2
                or code.position(code.starts[parent])!=side[3][:2] or words[3]!=code.words[parent-2]
                or any(re.fullmatch(r'[A-Za-z_]\w*',words[i],re.ASCII) is None for i in (1,3,5))):
            return None
        slots.append(tuple(code.region(token+i,token+i) for i in (1,3,5)))
    first=spans[1][0]+new_begin; last=spans[1][0]+new_end-1
    low=bisect.bisect_left(code.starts,code.offsets[first-1]);high=bisect.bisect_left(code.starts,code.offsets[last])
    brace=end-1; excluded={'let','use','extern','impl','mod','enum','struct','const','static','type',
                         'trait','union','macro_rules','macro','fn','async','move','#','|','||'}
    _construct_charge(work,2*(high-low)+1)
    if (token+8!=brace or code.pairs.get(brace,0)<high or low>=high
            or any(code.words[i] in excluded or code.words[i]=='!' and code.words[i+1] in ('(','{','[')
                   or (i in code.pairs and not low<=code.pairs[i]<high)
                   or (code.parents[i]!=brace and (code.parents[i] is None or not low<=code.parents[i]<high))
                   for i in range(low,high))):
        return None
    return slots,list(range(first,last+1))


def retained_inline_callback_obligations(name,sources,counts,descriptors,inventories,selected,
                                         indexes,head_counts,work):
    """Match byte-identical rows and closed raw owners around independently checked edits."""
    direct_loop=descriptors[0]['attributes']==['pub']
    if (not direct_loop and head_counts is None) or descriptors[0]['context']!=descriptors[1]['context']:
        return None
    if any(d['signature']!=descriptors[0]['signature'] for d in descriptors):
        return None
    roots=[d['group'] for d in descriptors];spans=[r[:2] for r in roots]
    if direct_loop:
        if spans[1][1]-spans[1][0]<=spans[0][1]-spans[0][0]:
            return None
    elif not any(r.get('retained_statements') and r['base_range']==[spans[0][0]+1,spans[0][1]-1]
                 and r['head_range']==[spans[1][0]+1,spans[1][1]-1] for r in selected):
        return None
    sides=[retained_inline_callback_source(d,i,s,work,direct_loop=direct_loop)
           for d,i,s in zip(descriptors,inventories,sources)]
    if any(side is None for side in sides) or sides[0][-1] is None or (sides[1][-1] is not None)!=direct_loop:
        return None
    bodies=[s[first-1:last] for s,(first,last) in zip(sources,spans)]
    _construct_charge(work,len(bodies[0])*len(bodies[1])+3*sum(len(t)+1 for b in bodies for t in b))
    if any(not line.isascii() for body in bodies for line in body):
        return None
    a,b=spans[0][0],spans[1][0]
    operations=difflib.SequenceMatcher(None,*bodies,autojunk=False).get_opcodes()
    mapped={a+i:b+c+i-lo for tag,lo,hi,c,d in operations if tag=='equal' for i in range(lo,hi)}
    reverse={target:line for line,target in mapped.items()}
    nested_line=sides[0][-1][0][0]
    inserted=None
    if direct_loop:
        inserted=retained_loop_insertion(inventories,sides,spans,operations,work)
        if inserted is None:
            return None
    else:
        statements=inventories[0][3].get(nested_line,())
        _construct_charge(work,len(statements))
        code=inventories[0][0]
        retired=[row for row in statements if row['supported']
                 and all(code.position(code.starts[row[k]])[0]==nested_line for k in ('first','end'))]
        if (nested_line in mapped or len({r[0] for r in sides[0][-1]})!=1 or len(retired)!=1
                or head_counts.get(retired[0]['digest'],0)):
            return None
    lexical=[];forests=[]
    qualified=tuple(name.removeprefix('src/').removesuffix('.rs').split('/'))
    for side,(source,inventory,index,group,expected,da) in enumerate(zip(
            sources,inventories,indexes,roots,sides,counts)):
        code=inventory[0];first,last=spans[side]; translation=mapped if not side else reverse
        role_lines={line:line if not side else reverse[line] for line in translation}
        available=index.inventories.get(name,())
        _construct_charge(work,sum(len(o['regions'])+1 for o in available))
        touching=[o for o in available if any(r[0]<=last and r[2]>=first for r in o['regions'])]
        symbols={o['name']:o for o in touching}; owners=set();copies=[]
        _construct_charge(work,len(touching)+sum(len(o['name'])+1 for o in touching))
        if len(symbols)!=len(touching):
            return None
        for root in group[2]:
            symbol=root['name'];stem=symbol if direct_loop else symbol[:-3];path=plain_rust_function_symbol(stem)
            if (path is None or path.identifiers[1:]!=(*qualified,descriptors[side]['declaration'])
                    or not direct_loop and symbol!=stem+rust_same_crate_backref(path.modules,0)):
                return None
            parts=[root];depths=2 if direct_loop or not side else 1
            for depth in range(1,depths+1):
                child='_R'+'NC'*depth+stem[2:]+'0'*depth+rust_same_crate_backref(path.modules,depth)
                if child not in symbols or not direct_rust_callback_symbol(child,stem,path.modules,depth):
                    return None
                parts.append(symbols[child])
            geometry=[];states=[]
            for depth,owner in enumerate(parts):
                rows=owner['regions'];quantity=owner.get('count')
                _construct_charge(work,len(rows)*8+1)
                if (id(owner) in owners or symbols.get(owner['name']) is not owner
                        or index.name_counts[owner['name']]!=1 or owner.get('branches') or owner.get('mcdc_records')
                        or type(quantity) is not int or not 0<=quantity<COUNTER_LIMIT
                        or source_owner_span(owner,name,index.files,source) is None
                        or any(r[4]>=COUNTER_LIMIT for r in rows)):
                    return None
                owners.add(id(owner));present={tuple(r[:4]):r[4] for r in rows}
                need=expected[:3] if depth==0 else expected[3:5] if depth==1 else expected[-1]
                if len(present)!=len(rows) or any(present.get(span)!=quantity for span in need):
                    return None
                if depth!=1 and len(rows)!=len(need) or depth==1 and quantity!=root['count']:
                    return None
                if direct_loop and depth==1:
                    slots=inserted[0][side];line=slots[0][0]
                    if {tuple(r[:4]) for r in rows if r[0]<=line<=r[2]}!=set(slots):
                        return None
                    if side and not any(inserted[1][0]<=r[0]<=r[2]<=inserted[1][-1] for r in rows):
                        return None
                if depth==2 and not direct_loop:
                    continue
                limits=(need[0][:2],need[-1][2:])
                facts=[]
                for r in rows:
                    begin,end=r[0],r[2]
                    _construct_charge(work,end-begin+1)
                    if tuple(r[:2])<limits[0] or tuple(r[2:4])>limits[1]:
                        return None
                    aligned=[role_lines.get(line) for line in range(begin,end+1)]
                    if all(line is None for line in aligned):
                        continue
                    if aligned[0] is None or aligned!=list(range(aligned[0],aligned[0]+len(aligned))):
                        return None
                    facts.append(((depth,aligned[0],r[1],aligned[-1],r[3]),int(r[4]>0)))
                _construct_charge(work,len(facts)*(len(facts).bit_length()+1))
                facts.sort()
                geometry.extend(key for key,_ in facts);states.extend(hit for _,hit in facts)
            copies.append((path.identity,symbol,tuple(geometry),tuple(states),[o['name'] for o in parts]))
        if owners!={id(o) for o in touching}:
            return None
        observer=_ObserverWork(work)
        total=dict(_llvm22_rows(_llvm22_segments([r for o in touching for r in o['regions']],observer),observer))
        _construct_charge(work,last-first+1)
        if total!={n:da[n] for n in range(first,last+1) if n in da}:
            return None
        fn=descriptors[side]['row'];tokens=[];line_roles={}
        for token in range(fn['first'],fn['end']+1):
            number,col=code.position(code.starts[token])
            parent=code.parents[token]
            _construct_charge(work,len(code.words[token])+1)
            if number not in line_roles:
                text=source[number-1]
                _construct_charge(work,len(text)+1)
                line_roles[number]=(text,parent)
            if number not in role_lines:
                continue
            if parent is None:
                context=None
            else:
                pline,pcol=code.position(code.starts[parent])
                if pline not in role_lines:
                    return None
                context=(role_lines[pline],pcol)
            tokens.append((role_lines[number],col,code.words[token],context))
        _construct_charge(work,len(line_roles)+len(da.keys() & role_lines.keys()))
        occurrences=Counter(line_roles.values())
        if any(occurrences[line_roles[line]]!=1 for line in da.keys() & role_lines.keys() & line_roles.keys()):
            return None
        lexical.append(tokens);forests.append(copies)
    if lexical[0]!=lexical[1] or not forests[0] or not forests[1]:
        return None
    base,head=forests
    signatures={(o[0],o[2]) for o in base+head}
    if len(signatures)!=1:
        return None
    vectors=[[o[3] for o in members] for members in forests]
    if sorted(vectors[0])!=sorted(vectors[1]):
        return None
    _construct_charge(work,len(base)*len(head)*max(1,len(vectors[0][0])))
    fitting=compiled_hit_state_matching(*vectors,tuple([o[1] for o in side] for side in forests))
    if fitting is None:
        return None
    pairs={line:target for line,target in mapped.items() if line in counts[0] and target in counts[1]}
    leftovers=[line for line in range(spans[0][0],spans[0][1]+1) if line in counts[0] and line not in pairs]
    return pairs,dict(kind='retained-for-callback-regions' if direct_loop else 'retained-inline-callback-regions',
        file=name,base_range=list(spans[0]),head_range=list(spans[1]),pairs=[list(row) for row in sorted(pairs.items())],
        preserved_base_mapped=leftovers,
        **(dict(inserted_loop_lines=inserted[1],loop_slots=inserted[0]) if direct_loop
           else dict(removed_nested_callback_line=nested_line)),
        compiled_forests=[[o[4] for o in side] for side in forests],instance_matching=fitting,
        claim='Exact retained source only. Every unpaired base line remains in the ratios.')


def retained_context_entry(source, descriptor, inventory, line, work):
    """Bind a format-only direct error callback in its original loop statement."""
    code = inventory[0]
    function = descriptor['row']
    start = bisect.bisect_left(code.starts, code.offsets[line-1])
    end = bisect.bisect_left(code.starts, code.offsets[line])
    _construct_charge(work, end-start+1)
    if code.words[start:end] != ['.', 'with_context', '(', '||', '{']:
        return None
    closure = end-1
    closing = code.pairs[closure]
    terminator = code.position(code.starts[closing])[0]
    if (source[terminator-1].strip() != '})?;' or code.pairs[closure-2] != closing+1
            or code.words[closing+1:closing+4] != [')', '?', ';']):
        return None
    holder = code.parents[start]
    _construct_charge(work, len(inventory[1])+closing-closure)
    loops = [row for row in inventory[1] if row['opening']==holder and row['kind']=='for']
    if len(loops)!=1 or not loops[0]['supported'] or code.parents[holder]!=function['opening']:
        return None
    header=loops[0]['header']
    if (len(header)<4 or header[0]!='for' or header[2]!='in'
            or re.fullmatch(r'[A-Za-z_]\w*',header[1],re.ASCII) is None):
        return None
    binding=header[1]
    words = code.words[closure+1:closing]
    if len(words)==10 and words[-2]==',':
        words=words[:-2]+[')']
    if (len(words)!=9 or words[:3]!=['format','!','('] or not words[3].startswith('"')
            or words[4:7]!=[',',binding,'.'] or words[-1]!=')'
            or re.fullmatch(r'[A-Za-z_]\w*',words[7],re.ASCII) is None):
        return None
    receiver=bisect.bisect_left(code.starts,code.offsets[line-2])
    if code.parents[receiver]!=holder:
        return None
    parent=(code.region(start+1,start+1),code.region(closing+2,closing+2))
    child=(code.region(closure,closure), code.region(closure+1,closure+2), code.region(closing,closing))
    root=(code.region(function['first'],function['opening']-1),code.region(function['end'],function['end']))
    return terminator,binding,parent,child,root


def retained_context_assignment_obligations(name,sources,counts,descriptors,inventories,indexes_factory,work):
    """Bind retained source around a new result binding and its sole follow-up."""
    if (descriptors[0]['attributes']!=['pub','(','crate',')']
            or any(descriptors[0][key]!=descriptors[1][key] for key in ('signature','attributes','context'))):
        return None
    groups = [d['group'] for d in descriptors]
    old_first,old_last=groups[0][:2]
    new_first,new_last=groups[1][:2]
    if new_last-new_first!=old_last-old_first+1 or descriptors[0]['context'][0]:
        return None
    old,new=(source[group[0]-1:group[1]] for source,group in zip(sources,groups))
    _construct_charge(work,4*sum(len(line)+1 for line in old+new))
    if any(not line.isascii() for line in old+new):
        return None
    at = next((i for i,(a,b) in enumerate(zip(old,new)) if a!=b),len(old))
    if not 0<at<len(old)-2:
        return None
    receiver = re.fullmatch(r'([ \t]*)([A-Za-z_]\w*\.[A-Za-z_]\w*\([A-Za-z_0-9.,() ]*\))',old[at],re.ASCII)
    binding = re.fullmatch(r'([ \t]*)let (?P<name>[A-Za-z_]\w*) = (.+)',new[at],re.ASCII)
    if (receiver is None or binding is None or receiver.group(1)!=binding.group(1)
            or receiver.group(2)!=binding.group(3)):
        return None
    entries=[retained_context_entry(source,d,inventory,group[0]+at+1,work)
             for source,d,inventory,group in zip(sources,descriptors,inventories,groups)]
    if any(entry is None for entry in entries):
        return None
    index=entries[0][0]-old_first
    if (index!=entries[1][0]-new_first or entries[0][1]!=entries[1][1]
            or old[at+1:index+1]!=new[at+1:index+1] or old[index+1:]!=new[index+2:]):
        return None
    variable=binding['name'];loop_variable=entries[0][1];added=new_first+index+1
    statement=re.fullmatch(r'[ \t]*(?P<receiver>'+re.escape(variable)+r')\.[A-Za-z_]\w*\('
        +re.escape(loop_variable)+r'\.[A-Za-z_]\w*\.[A-Za-z_]\w*\(\)\)\?;',new[index+1],re.ASCII)
    if statement is None or not counts[1].get(added,0):
        return None
    old_line,new_line=old_first+at,new_first+at
    function=descriptors[0]['row']
    _construct_charge(work,function['end']-function['first']+1)
    if (old_line not in counts[0] or new_line not in counts[1]
            or variable in inventories[0][0].words[function['first']:function['end']+1]):
        return None
    shift=binding.start(3)-receiver.start(2)
    binding_slot=(new_line,binding.start('name')+1,new_line,binding.end('name')+1)
    follow_slot=(added,statement.start('receiver')+1,added,statement.end('receiver')+1)
    indexes=indexes_factory()
    signatures=[];vectors=[];identities=[];forest_names=[]
    qualified=tuple(name.removeprefix('src/').removesuffix('.rs').split('/'))
    for side,(source,group,index,entry,mapped) in enumerate(zip(sources,groups,indexes,entries,counts)):
        first,last,roots=group
        available=index.inventories.get(name,())
        _construct_charge(work,sum(len(o['regions'])+1 for o in available))
        forest=[o for o in available if any(r[0]<=last and r[2]>=first for r in o['regions'])]
        by_name={o['name']:o for o in forest}
        _construct_charge(work,len(forest)+sum(len(o['name'])+len(o['regions'])+1 for o in forest))
        if len(forest)!=2*len(roots) or len(by_name)!=len(forest):
            return None
        owned=set();states=[];ids=[];copy_names=[]
        for root in roots:
            symbol=root['name'];shape=plain_rust_function_symbol(symbol)
            if shape is None or shape.identifiers[1:]!=(*qualified,descriptors[side]['declaration']):
                return None
            child_symbol='_RNC'+symbol[2:]+'0'+rust_same_crate_backref(shape.modules,1)
            child=by_name.get(child_symbol)
            if child is None or not direct_rust_callback_symbol(child_symbol,symbol,shape.modules):
                return None
            projected=[];counts_by_role=[]
            for depth,owner in enumerate((root,child)):
                raw=owner['regions'];count=owner.get('count')
                _construct_charge(work,8*len(raw)+len(owner['name'])+1)
                if (id(owner) in owned or by_name.get(owner['name']) is not owner
                        or index.name_counts[owner['name']]!=1 or owner.get('branches') or owner.get('mcdc_records')
                        or type(count) is not int or not 0<=count<COUNTER_LIMIT
                        or source_owner_span(owner,name,index.files,source) is None or any(r[4]>=COUNTER_LIMIT for r in raw)):
                    return None
                owned.add(id(owner));region_counts={tuple(r[:4]):r[4] for r in raw}
                if len(region_counts)!=len(raw):
                    return None
                slots=entry[3] if depth else entry[4]
                if any(region_counts.get(slot)!=count for slot in slots) or depth and len(raw)!=len(slots):
                    return None
                if depth==0:
                    low,high=entry[3][0][:2],entry[3][-1][2:]
                    touching={tuple(r[:4]) for r in raw if tuple(r[:2])<high and low<tuple(r[2:4])}
                    # Only the parent dispatch before and the error propagation after the body.
                    if touching or any(slot not in region_counts for slot in entry[2]):
                        return None
                    if region_counts[entry[2][1]]!=child['count']:
                        return None
                    if side and (binding_slot not in region_counts
                            or region_counts.get(follow_slot)!=region_counts[binding_slot]
                            or region_counts[entry[2][0]]!=region_counts[binding_slot]+child['count']):
                        return None
                rows=[]
                for r in raw:
                    if not first<=r[0]<=r[2]<=last:
                        return None
                    if side and (r[0]<=added<=r[2] or tuple(r[:4])==binding_slot):
                        if depth or r[0]!=r[2]:
                            return None
                        continue
                    begin,col,end,endcol=r[:4]
                    if side:
                        if (begin==new_line)!=(end==new_line):
                            return None
                        if begin==new_line:
                            if col<binding.start(3)+1:
                                return None
                            col-=shift;endcol-=shift
                        begin-=int(begin>added);end-=int(end>added)
                    rows.append(((begin-first,col,end-first,endcol),int(r[4]>0)))
                _construct_charge(work,len(rows)*(len(rows).bit_length()+1))
                rows.sort()
                projected.append(tuple(r[0] for r in rows))
                counts_by_role.extend((int(count>0),*(r[1] for r in rows)))
            signatures.append((shape.identity,tuple(projected)))
            states.append(tuple(counts_by_role));ids.append(symbol);copy_names.append((symbol,child_symbol))
        if owned!={id(o) for o in forest}:
            return None
        observer=_ObserverWork(work)
        observed=dict(_llvm22_rows(_llvm22_segments([r for o in forest for r in o['regions']],observer),observer))
        _construct_charge(work,last-first+1)
        if observed!={n:mapped[n] for n in range(first,last+1) if n in mapped}:
            return None
        vectors.append(states);identities.append(ids);forest_names.append(copy_names)
    if len(set(signatures))!=1 or sorted(vectors[0])!=sorted(vectors[1]):
        return None
    _construct_charge(work,len(vectors[0])*len(vectors[1])*len(vectors[0][0]))
    matching=compiled_hit_state_matching(*vectors,identities)
    if matching is None:
        return None
    pairs={line:line+new_first-old_first+int(line>entries[0][0])
           for line in range(old_first,old_last+1) if line in counts[0] and line!=old_line}
    if any(target not in counts[1] for target in pairs.values()):
        return None
    return pairs,dict(kind='retained-context-assignment',file=name,base_range=[old_first,old_last],
        head_range=[new_first,new_last],pairs=[list(pair) for pair in sorted(pairs.items())],
        preserved_base_mapped=[old_line],added_head_lines=[new_line,added],compiled_forests=forest_names,
        parent_slots=[entry[2] for entry in entries],child_slots=[entry[3] for entry in entries],
        instance_matching=matching,claim='Unchanged dispatch and callback only. Changed work remains in coverage.')
