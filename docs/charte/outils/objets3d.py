#!/usr/bin/env python3
"""Objets 3D de la borne (charte v2), modélisés et rendus par Blender (module Python `bpy`, moteur Cycles).

Tout est décrit ici : aucun modèle, aucune texture ni image externe.

Usage : python3 objets3d.py <séquence> <jour|nuit> <dossier> [échantillons]
  séquences : embleme-pivot embleme-herse embleme-construction cle cle-destination cle-blanche
              bouclier disque analyse fichier
Écrit <dossier>/<séquence>-<thème>-NNN.png (deux fois la taille finale) ; `bandes3d.py` assemble ensuite.
"""
import bpy, sys, math
from mathutils import Vector
SEQ={'embleme-pivot':(24,240,240),'embleme-herse':(16,240,240),'embleme-construction':(32,240,240),'cle':(16,240,240),
 'cle-destination':(16,240,240),'cle-blanche':(1,240,240),'bouclier':(14,240,240),'disque':(18,240,240),'analyse':(12,400,140),'fichier':(1,28,28)}
nom=sys.argv[1]; NUIT=sys.argv[2]=='nuit'; SP=int(sys.argv[4]) if len(sys.argv)>4 else 48
N,W,H=SEQ[nom]; W*=2; H*=2
quoi={'cle-destination':'sortie','cle-blanche':'cle','fichier':'bloc'}.get(nom,nom.split('-')[0] if nom.startswith('embleme') else nom)
def ease(p): p=min(1,max(0,p)); return 4*p**3 if p<.5 else 1-(-2*p+2)**3/2
bpy.ops.wm.read_factory_settings(use_empty=True)
sc=bpy.context.scene
def srgb(h):
    return [((int(h[i:i+2],16)/255+0.055)/1.055)**2.4 for i in (1,3,5)]+[1]
def mat(n,col,rough=.6,metal=0,emit=0):
    m=bpy.data.materials.new(n); m.use_nodes=True; b=m.node_tree.nodes['Principled BSDF']
    b.inputs['Base Color'].default_value=srgb(col); b.inputs['Roughness'].default_value=rough; b.inputs['Metallic'].default_value=metal
    if emit: b.inputs['Emission Color'].default_value=srgb(col); b.inputs['Emission Strength'].default_value=emit
    return m

def pierre(n,col,h=.34):
    m=mat(n,col,.82); N=m.node_tree.nodes; L=m.node_tree.links; b=N['Principled BSDF']
    uv=N.new('ShaderNodeUVMap'); br=N.new('ShaderNodeTexBrick'); br.inputs['Scale'].default_value=1; br.inputs['Brick Width'].default_value=.74; br.inputs['Row Height'].default_value=h
    br.inputs['Mortar Size'].default_value=.018; br.inputs['Mortar Smooth'].default_value=.35; c=srgb(col)
    br.inputs['Color1'].default_value=[x*1.13 for x in c[:3]]+[1]; br.inputs['Color2'].default_value=[x*.9 for x in c[:3]]+[1]; br.inputs['Mortar'].default_value=[x*.62 for x in c[:3]]+[1]
    no=N.new('ShaderNodeTexNoise'); no.inputs['Scale'].default_value=9; no.inputs['Detail'].default_value=5
    bu=N.new('ShaderNodeBump'); bu.inputs['Strength'].default_value=.55; bu.inputs['Distance'].default_value=.03; bu.invert=True
    b2=N.new('ShaderNodeBump'); b2.inputs['Strength'].default_value=.12; b2.inputs['Distance'].default_value=.05
    L.new(uv.outputs[0],br.inputs['Vector']); L.new(br.outputs['Color'],b.inputs['Base Color']); L.new(br.outputs['Fac'],bu.inputs['Height']); L.new(no.outputs[0],b2.inputs['Height']); L.new(b2.outputs[0],bu.inputs['Normal']); L.new(bu.outputs[0],b.inputs['Normal']); return m
def box(c,d,m,bev=.02,par=None):
    bpy.ops.mesh.primitive_cube_add(size=1,location=c); o=bpy.context.object; o.scale=d
    bpy.ops.object.transform_apply(location=False,rotation=False,scale=True)
    o.data.materials.append(m)
    if bev:
        b=o.modifiers.new('b','BEVEL'); b.width=bev; b.segments=4; b.limit_method='ANGLE'
        for p in o.data.polygons: p.use_smooth=True
        o.modifiers.new('w','WEIGHTED_NORMAL')
    if par: o.parent=par
    return o
def coupe(o,k):
    m=o.modifiers.new('x','BOOLEAN'); m.object=k; m.operation='DIFFERENCE'; m.solver='EXACT'
    # la coupe avant le chanfrein
    while o.modifiers.find('x')>0 and o.modifiers[0]!=m: 
        bpy.context.view_layer.objects.active=o; bpy.ops.object.modifier_move_up(modifier='x')
    m.name='coupe'; k.hide_render=True; k.hide_set(True)
def aire(loc,vers,e,t,col='#ffffff'):
    l=bpy.data.lights.new('l','AREA'); l.energy=e; l.size=t; l.color=srgb(col)[:3]
    o=bpy.data.objects.new('l',l); sc.collection.objects.link(o); o.location=loc; o.parent=studio
    o.rotation_euler=(Vector(vers)-Vector(loc)).to_track_quat('-Z','Y').to_euler(); return o
def uv(o):
    bpy.ops.object.select_all(action='DESELECT'); o.select_set(True); bpy.context.view_layer.objects.active=o
    bpy.ops.object.mode_set(mode='EDIT'); bpy.ops.mesh.select_all(action='SELECT'); bpy.ops.uv.cube_project(cube_size=1,correct_aspect=False,scale_to_bounds=False); bpy.ops.object.mode_set(mode='OBJECT'); return o
def cyl(r,h,loc,m,rot=(0,0,0),bev=.02,par=None,v=96):
    bpy.ops.mesh.primitive_cylinder_add(vertices=v,radius=r,depth=h,location=loc,rotation=rot); o=bpy.context.object; o.data.materials.append(m)
    b=o.modifiers.new('b','BEVEL'); b.width=bev; b.segments=4; b.limit_method='ANGLE'
    for p in o.data.polygons: p.use_smooth=True
    o.modifiers.new('w','WEIGHTED_NORMAL')
    if par: o.parent=par
    return o
def ortho(yaw,pitch,vers,larg,dy=0): # dy : décalage vertical du cadrage, en pixels finals
    c=bpy.data.cameras.new('c'); c.type='ORTHO'; c.ortho_scale=larg; c.shift_y=dy*2/max(W,H); o=bpy.data.objects.new('c',c); sc.collection.objects.link(o); o.parent=studio
    y,p=math.radians(yaw),math.radians(pitch); d=Vector((math.sin(y)*math.cos(p),-math.cos(y)*math.cos(p),math.sin(p)))*30; o.location=Vector(vers)+d
    o.rotation_euler=(-d).to_track_quat('-Z','Y').to_euler(); sc.camera=o
def vide():
    e=bpy.data.objects.new('e',None); sc.collection.objects.link(e); return e
studio=vide() # caméra et lumières : les tourner ensemble revient à tourner l'objet
LAITON=mat('l','#d6a848' if NUIT else '#c8953a',.3,1); ACIER=mat('a','#c9ced2',.26,.95); TROU=mat('t','#0a0b0c',.9)
w=bpy.data.worlds.new('w'); sc.world=w; w.use_nodes=True; w.node_tree.nodes['Background'].inputs[0].default_value=srgb('#efe9dd'); w.node_tree.nodes['Background'].inputs[1].default_value=.62
anim=lambda i:None
if quoi=='embleme':
    P=pierre('p','#8f897e' if NUIT else '#565b61'); PS=pierre('ps','#7f786c' if NUIT else '#474c51',.3); CO=mat('co','#a8a194' if NUIT else '#6b7076',.8)
    SO=mat('so','#6c665a' if NUIT else '#43403a',.85)
    uv(box((0,.1,-.16),(8.3,3.9,.42),SO,.06))
    Z=.05; eG,eC,eD=vide(),vide(),vide()
    def groupe(e,avant):
        for o in set(bpy.data.objects)-avant-{e}:
            if o.parent is None: o.parent=e
    def tour(x):
        uv(box((x,0,2.55+Z),(2.2,2.3,5.1),P,.05)); box((x,0,5.02+Z),(2.52,2.62,.2),CO,.05); uv(box((x,0,5.32+Z),(2.52,2.62,.42),PS,.04))
        for dx in(-.97,0,.97):
            for dy in(-1.02,1.02): uv(box((x+dx,dy,5.78+Z),(.58,.58,.62),PS,.05))
        for dx in(-.97,.97): uv(box((x+dx,0,5.78+Z),(.58,.58,.62),PS,.05))
        box((x,-1.14,3.45+Z),(.36,.06,1.3),CO,.03); box((x,-1.165,3.45+Z),(.17,.04,1.06),TROU,0)
        box((x,0,.2+Z),(2.44,2.54,.4),CO,.06)
    vus=set(bpy.data.objects); tour(-2.5); groupe(eG,vus); vus=set(bpy.data.objects); tour(2.5); groupe(eD,vus); vus=set(bpy.data.objects)
    c=uv(box((0,.15,2.05+Z),(3.0,1.7,4.1),P,.04)); box((0,.1,3.98+Z),(2.9,1.96,.18),CO,.04)
    for dx in(-.98,0,.98): uv(box((dx,-.5,4.38+Z),(.6,.5,.62),PS,.05))
    k=box((0,.1,.9),(1.9,3,2.0),TROU,0); bpy.ops.mesh.primitive_cylinder_add(vertices=96,radius=.95,depth=3,location=(0,.1,1.88),rotation=(math.pi/2,0,0)); k2=bpy.context.object
    coupe(c,k); m=c.modifiers.new('x','BOOLEAN'); m.object=k2; m.operation='DIFFERENCE'; bpy.context.view_layer.objects.active=c; bpy.ops.object.modifier_move_to_index(modifier='x',index=1); k2.hide_render=True
    # claveaux de l'arc
    for i in range(9):
        a=math.pi*(i+.5)/9; o=box((1.12*math.cos(a),-.74,1.88+1.12*math.sin(a)),(.34,.12,.36),CO,.035); o.rotation_euler=(0,-a,0)
    for sx in(-1.12,1.12):
        for z_ in(.42,.98,1.54): box((sx,-.74,z_),(.34,.12,.5),CO,.035)
    groupe(eC,vus); g=vide()
    for i in range(5): 
        o=box((-.7+i*.35,-.42,1.62),(.11,.11,2.6),LAITON,.03,g); 
        bpy.ops.mesh.primitive_cone_add(vertices=4,radius1=.078,radius2=0,depth=.2,location=(-.7+i*.35,-.42,.22),rotation=(math.pi,0,math.pi/4)); q=bpy.context.object; q.data.materials.append(LAITON); q.parent=g
    for i in range(4): box((0,-.42,.62+i*.62),(1.86,.1,.1),LAITON,.03,g)
    aire((-7,-9,10),(0,0,2.4),2300,3.4,'#fff1dc'); aire((9,-7,5),(0,0,2),620,6,'#dfe8f5'); aire((0,5.5,2),(0,0,1),420,2,'#ffdfa8')
    ortho(24,17,(0,0,2.75),10.2)
    if nom=='embleme-construction':
        # Les murs montent du sol : tout ce qui est sous le dessus du socle est transparent.
        for m in (P,PS,CO,TROU,LAITON):
            n=m.node_tree.nodes; l=m.node_tree.links; ge=n.new('ShaderNodeNewGeometry'); se=n.new('ShaderNodeSeparateXYZ'); gt=n.new('ShaderNodeMath'); gt.operation='GREATER_THAN'; gt.inputs[1].default_value=Z
            tr=n.new('ShaderNodeBsdfTransparent'); mx=n.new('ShaderNodeMixShader'); l.new(ge.outputs['Position'],se.inputs[0]); l.new(se.outputs['Z'],gt.inputs[0]); l.new(gt.outputs[0],mx.inputs[0]); l.new(tr.outputs[0],mx.inputs[1]); l.new(n['Principled BSDF'].outputs[0],mx.inputs[2]); l.new(mx.outputs[0],n['Material Output'].inputs['Surface'])
    def anim(i):
        lev=1
        if nom=='embleme-pivot': studio.rotation_euler=(0,0,math.radians(-48*ease(i/23)))
        elif nom=='embleme-herse': lev=1-ease(i/15)
        else:
            p=min(1,i/23)*2.2; mg,mc,md=ease(p),ease(p-.5),ease(p-.25); lev=ease((i-24)/7) if i>=24 else 0
            eG.location=(0,0,-6.3*(1-mg)); eD.location=(0,0,-6.3*(1-md)); eC.location=(0,0,-4.9*(1-mc))
        g.location=(0,0,1.62*lev+eC.location.z)
elif quoi in('cle','sortie'):
    so=quoi=='sortie'; bl=nom=='cle-blanche'; CO=mat('co','#f1eee7' if bl else '#7d8288' if NUIT else '#25292d',.34); BA=mat('ba','#23272a',.4) if so else LAITON
    if so: CO=mat('cl','#d2a244' if NUIT else '#b98832',.34,.92)
    e=vide(); K=.46
    box((-.5,0,K),(3.1,1.56,.7),CO,.16,e); box((1.16,0,K),(.24,1.3,.54),mat('jo','#17191b',.5),.05,e)
    f=box((1.86,0,K),(1.3,1.14,.44),ACIER,.03,e); kk=box((2.5,0,K-.03),(.7,1.0,.28),TROU,0); coupe(f,kk); kk.parent=e; box((1.95,0,K-.12),(1.05,.98,.1),mat('la','#e9e6df',.5),.01,e)
    for y in(-.26,.26): box((1.92,y,K+.215),(.26,.22,.02),TROU,.004,e)
    cyl(.34,.05,(-1.42,0,K+.35),BA,par=e,bev=.015); cyl(.17,.06,(-1.42,0,K+.352),CO,par=e,bev=.01)
    box((-.35,0,K+.352),(1.0,.1,.02),BA,.008,e)
    aire((-3,-6,7),(0,0,.5),560,3,'#fff1dc'); aire((6,-3,5),(0,0,.4),220,5,'#dfe8f5'); aire((-1,6,4),(0,0,.6),200,3)
    ortho(-26,31,(.12,0,.4),6.1,-1)
    def anim(i): e.rotation_euler=(0,0,math.radians((60 if so else -60)*(1-ease(i/15)))) if N>1 else (0,0,0)
elif quoi=='bouclier':
    VE=mat('ve','#3f9e70' if NUIT else '#1e6b45',.35); BL=mat('bl','#f8f6f2',.4)
    base=[(0,2.0),(.55,1.86),(1.2,1.62),(1.2,.35),(1.1,-.25),(.85,-.8),(.45,-1.2),(0,-1.45)]; base=base+[(-x,y) for x,y in base[-2:0:-1]]
    e=vide()
    def plaque(pts,ep,y,m,bw=.06):
        me=bpy.data.meshes.new('m'); n=len(pts); V=[(x,y,z) for x,z in pts]+[(x,y+ep,z) for x,z in pts]
        me.from_pydata(V,[],[list(range(n)),list(range(2*n-1,n-1,-1))]+[[i,i+n,(i+1)%n+n,(i+1)%n] for i in range(n)]); me.update(); me.validate()
        o=bpy.data.objects.new('p',me); sc.collection.objects.link(o); me.materials.append(m)
        bpy.context.view_layer.objects.active=o; bpy.ops.object.mode_set(mode='EDIT'); bpy.ops.mesh.select_all(action='SELECT'); bpy.ops.mesh.normals_make_consistent(inside=False); bpy.ops.object.mode_set(mode='OBJECT')
        b=o.modifiers.new('b','BEVEL'); b.width=bw; b.segments=4; b.limit_method='ANGLE'; b.angle_limit=.9; o.parent=e; o.location=(0,0,1.62)
    plaque([(x*1.12,(y-.27)*1.1+.27) for x,y in base],.42,-.16,LAITON,.07); plaque(base,.5,-.3,VE,.07)
    plaque([(-.72,.3),(-.45,.55),(-.12,.2),(.56,.98),(.82,.74),(-.1,-.32)],.16,-.42,BL,.05)
    aire((-4,-6,6),(0,0,1.4),720,2.6,'#fff1dc'); aire((6,-4,3),(0,0,1.4),260,5,'#dfe8f5')
    ortho(-20,14,(0,0,1.72),5.0,10)
    def anim(i): e.rotation_euler=(0,0,math.radians(-84*(1-ease(i/13))))
elif quoi=='disque':
    e=vide(); d=cyl(1.75,.09,(0,0,.1),mat('di','#c6ccd4',.16,1),bev=.02,v=180); k=cyl(.24,1,(0,0,.1),TROU,bev=0,v=96); k.modifiers.clear(); coupe(d,k)
    o=cyl(.62,.1,(0,0,.1),LAITON,bev=.01); k3=cyl(.26,1,(0,0,.1),TROU,bev=0); k3.modifiers.clear(); coupe(o,k3)
    # deux repères opposés sur le moyeu : un demi-tour se voit et la boucle se referme
    for x in(-.44,.44): box((x,0,.1505),(.22,.08,.002),TROU,0,d)
    aire((-3,-6,6),(0,0,.1),420,2,'#fff1dc'); aire((1.5,5,2.75),(.9,0,.1),85,1.5,'#9fc4ff'); aire((-1.7,5,2.6),(-1,0,.1),34,.9,'#ffd9b0')
    ortho(0,27.4,(0,0,.145),240*1.75/100.8,-4)
    def anim(i): d.rotation_euler=(0,0,math.radians(10*i))
elif quoi=='analyse':
    e=vide(); CA=mat('ca','#23282d' if NUIT else '#f3f0ea',.7); BO=mat('bo','#3a4148' if NUIT else '#d9d3c6',.6); LI=mat('li','#7a828a' if NUIT else '#6b665c',.6); OK=mat('ok','#3f9e70' if NUIT else '#1e6b45',.5)
    box((0,0,.12),(6.0,2.9,.24),BO,.14,e); box((0,0,.2),(5.7,2.6,.2),CA,.1,e)
    larg=[2.3,3.9,1.9,3.3,2.7]; bars=[]
    for i,l in enumerate(larg):
        y=.98-i*.49; a=box((-2.35,y,.35),(.26,.26,.16),LI,.05,e); b=box((-1.95+l/2,y,.34),(l,.2,.13),LI,.06,e); bars.append((y,a,b))
    FA=mat('fa','#2f7fc4',.25,0,.55); f=box((0,0,.62),(6.5,.12,.12),FA,.05,e)
    for x in(-3.25,3.25): box((x,0,0),(.3,.3,.3),LAITON,.07,f)
    lu=bpy.data.lights.new('f','AREA'); lu.shape='RECTANGLE'; lu.size=6; lu.size_y=.15; lu.energy=26; lu.color=srgb('#4aa3ec')[:3]; lo=bpy.data.objects.new('f',lu); sc.collection.objects.link(lo)
    aire((-4,-6,7),(0,0,0),520,3,'#fff1dc'); aire((6,-3,5),(0,0,0),160,5,'#dfe8f5')
    ortho(-9,46,(0,0,.2),9.9,1)
    def anim(i):
        y=1.25-2.5*i/11; f.location=(0,y,.62); lo.location=(0,y,.55)
        for yy,a,b in bars:
            for o in(a,b): o.data.materials[0]=OK if yy>y else LI
elif quoi=='bloc':
    box((0,0,.5),(1,1,1),mat('bb','#7fb2e0' if NUIT else '#285a86',.35),.1); aire((-3,-6,7),(0,0,.5),420,3,'#fff1dc'); ortho(-26,31,(0,0,.5),1.62)
bpy.ops.mesh.primitive_plane_add(size=80,location=(0,0,-.37 if quoi=='embleme' else 0)); bpy.context.object.is_shadow_catcher=True; bpy.context.object.hide_render=quoi=='bloc'
sc.render.threads_mode='FIXED'; sc.render.threads=1 # un cœur par séquence : en lancer plusieurs à la fois
sc.render.engine='CYCLES'; sc.cycles.samples=SP; sc.cycles.use_denoising=True; sc.cycles.max_bounces=5; sc.render.use_persistent_data=True
sc.render.resolution_x=W; sc.render.resolution_y=H; sc.view_settings.view_transform='Standard'; sc.render.film_transparent=True
seules=[int(x) for x in sys.argv[5].split(',')] if len(sys.argv)>5 else range(N)
for i in seules:
    anim(i); bpy.context.view_layer.update(); sc.render.filepath=f"{sys.argv[3]}/{nom}-{'nuit' if NUIT else 'jour'}-{i:03d}.png"; bpy.ops.render.render(write_still=True)
