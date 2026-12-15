"""Read-only normalization shared by analysis scripts. No network or credentials."""
import csv
import json
import re
from pathlib import Path

NATIVE = 'application/vnd.google-apps.'
FOLDER = NATIVE + 'folder'
SHORTCUT = NATIVE + 'shortcut'
SHORT_MIME = {'folder': FOLDER, 'shortcut': SHORTCUT, 'gdoc': NATIVE+'document', 'gsheet': NATIVE+'spreadsheet', 'gslides': NATIVE+'presentation', 'gform': NATIVE+'form', 'gdraw': NATIVE+'drawing', 'md':'text/markdown','pdf':'application/pdf','jpg':'image/jpeg','jpeg':'image/jpeg','png':'image/png','mp3':'audio/mpeg','wav':'audio/wav','zip':'application/zip','json':'application/json','txt':'text/plain'}

def pick(row, *names):
    for name in names:
        if name in row:
            return row[name]
    return None

def size(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r'[0-9]+', value.strip()):
        return int(value)
    return None

def checksum(value, length):
    if isinstance(value,str) and re.fullmatch(r'[0-9a-fA-F]{%d}'%length,value.strip()):
        return value.strip().lower()
    return None

def normalize(row, me=None):
    if not isinstance(row,dict):
        raise ValueError('record must be an object')
    ident=pick(row,'file_id','id'); name=pick(row,'name','title'); mime=pick(row,'mime','mimeType','mime_type')
    if not isinstance(ident,str) or not ident or ident.strip()!=ident or not isinstance(name,str) or not isinstance(mime,str) or not mime:
        raise ValueError('valid full ID, raw name and MIME required')
    mime=SHORT_MIME.get(mime.lower(),mime.lower() if '/' in mime else 'ext/'+mime.lower())
    parents=pick(row,'parent_ids','parents','parentId')
    if isinstance(parents,str): parents=[parents] if parents else []
    if parents is None: parents=[]
    if not isinstance(parents,list) or not all(isinstance(x,str) and x for x in parents): raise ValueError('invalid parents')
    own=pick(row,'owner_status'); owner=pick(row,'owner')
    if own not in ('managed','other','unknown'):
        own=('managed' if owner==me else 'other') if me and isinstance(owner,str) and owner else 'unknown'
    elif me and isinstance(owner,str) and owner and own != 'unknown' and own != ('managed' if owner==me else 'other'):
        raise ValueError('contradictory ownership evidence')
    raw_size=pick(row,'size_bytes','size','fileSize'); raw_sha=pick(row,'sha256','sha256_checksum','sha256Checksum'); raw_md5=pick(row,'md5','md5_checksum','md5Checksum')
    b=size(raw_size); sha=checksum(raw_sha,64); md5=checksum(raw_md5,32)
    unknown=set(row.get('unknown_fields') or [])
    if b is None: unknown.add('size_bytes')
    if own=='unknown': unknown.add('owner_status')
    if not parents: unknown.add('parent_ids')
    if raw_sha not in (None,'') and sha is None: unknown.add('invalid_sha256')
    if raw_md5 not in (None,'') and md5 is None: unknown.add('invalid_md5')
    modified=pick(row,'modified_at','modifiedTime','modified_time')
    if not modified: unknown.add('modified_at')
    return {'file_id':ident,'name':name,'mime':mime,'parent_ids':sorted(set(parents)), 'size_bytes':b,'modified_at':modified,'created_at':pick(row,'created_at','createdTime','created_time'),'observed_at':row.get('observed_at'),'owner_status':own,'visibility_status':pick(row,'visibility_status','source_visibility_status') or 'unknown','sha256':sha,'md5':md5,'source':row.get('source') or 'provided_inventory','unknown_fields':sorted(unknown),'path':row.get('path')}

def read_inventory(path,me=None):
    rows={}; conflicts=set(); errors=[]; repeats=0; raw_count=0
    def add(raw,location):
        nonlocal repeats,raw_count
        raw_count+=1
        try: r=normalize(raw,me)
        except (ValueError,TypeError,OverflowError) as e: errors.append({'location':location,'error':str(e)}); return
        ident=r['file_id']
        if ident in conflicts: return
        old=rows.get(ident)
        if old is not None:
            repeats+=1
            # observation timestamps/provenance are not content identity. Do not merge conflicting facts.
            ignore={'observed_at','source','path','unknown_fields'}
            if any(old[k]!=r[k] for k in old if k not in ignore):
                conflicts.add(ident); del rows[ident]
            return
        rows[ident]=r
    with open(path,encoding='utf-8-sig',newline='') as f:
        if Path(path).suffix.lower() in ('.tsv','.tab'):
            reader=csv.DictReader(f,delimiter='\t',strict=True)
            if not reader.fieldnames or not {'id','title','mimeType','size','modifiedTime','parentId'}.issubset(reader.fieldnames):
                raise ValueError('legacy TSV header requires id,title,mimeType,size,modifiedTime,parentId')
            if len(set(reader.fieldnames))!=len(reader.fieldnames): raise ValueError('duplicate TSV headers')
            try:
                for raw in reader:
                    if None in raw or any(v is None for v in raw.values()):
                        errors.append({'location':reader.line_num,'error':'incorrect column count'}); raw_count+=1
                    else: add(raw,reader.line_num)
            except csv.Error as e: errors.append({'location':reader.line_num,'error':str(e)})
        else:
            for n,line in enumerate(f,1):
                if not line.strip(): continue
                try: raw=json.loads(line)
                except (ValueError,TypeError) as e: errors.append({'location':n,'error':'invalid JSON'}); raw_count+=1; continue
                add(raw,n)
    return list(rows.values()),{'input_records':raw_count,'unique_valid_records':len(rows),'repeated_observations':repeats,'conflicting_ids':sorted(conflicts),'invalid_rows':errors,'input_integrity_ok':not (errors or conflicts),'scope_completeness':'unknown'}

def binary(r): return not r['mime'].startswith(NATIVE)

def real(r): return r['mime'] not in (FOLDER,SHORTCUT)
